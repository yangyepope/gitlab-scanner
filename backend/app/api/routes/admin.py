"""Admin REST API — for management console integration (task #180).

All endpoints under `/api/v1/admin/*`. Auth: `X-Admin-Token` header with
the shared secret in `settings.SCANNER_ADMIN_TOKEN`. omniapi backend
holds this token and proxies operator actions from the React frontend.

Endpoints:

  GET   /api/v1/admin/findings              — list + filter + paginate
  GET   /api/v1/admin/findings/{id}         — single finding detail
  POST  /api/v1/admin/findings/{id}/triage  — mark fp/fixed/wontfix/...
  GET   /api/v1/admin/services              — list services from manifest
  GET   /api/v1/admin/services/{name}/scan-runs — scan history per service
  POST  /api/v1/admin/scan                  — trigger scan-on-demand
  GET   /api/v1/admin/stats                 — dashboard totals
  GET   /api/v1/admin/finding-review-stats  — AI post-process review effect
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
from datetime import datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import Integer, and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.deps import (
    CoordinatorDep,
    GroupClientDep,
    ManifestDep,
    SessionFactoryDep,
    require_admin_token,
)
from app.db.models import (
    AiCustomRuleRow,
    AiHuntCategoryRow,
    DastRunRow,
    FindingInterfaceLinkRow,
    FindingRow,
    FindingScanRunRow,
    FindingVerdictRow,
    ProjectConfigRow,
    ProjectRow,
    ScanEngineRunRow,
    ScanRunRow,
    ServiceInterfaceRow,
    ServiceKnowledgeDocRow,
    ServiceProfileRow,
    ServiceRecordRow,
    ServiceSystemProfileRow,
)
from app.models import ChangeEvent, ServiceChange
from app.services import config_store
from app.services import project_config_store
from app.services.gitlab.group_import import (
    DiscoveredRepo,
    GitLabAuthError,
    GitLabGroupClient,
    GroupNotFoundError,
)
from app.services.project_store import ensure_project
from app.services.source import cached_shas, evict_cached_sha, resolve_project
from app.services.dast.runner import run_dast_scan
from app.core.config import settings
from app.services.findings.writer import (
    CloseReasonLiteral,
    close_finding,
    reopen_finding,
)
from app.services.engines import (
    BANDIT_ENGINE_NAME,
    CODEQL_ENGINE_NAME,
    DEPENDENCY_CHECK_ENGINE_NAME,
    GITLEAKS_ENGINE_NAME,
    RETIRE_ENGINE_NAME,
    SEMGREP_ENGINE_NAME,
    SPOTBUGS_ENGINE_NAME,
    TRIVY_ENGINE_NAME,
    TRUFFLEHOG_ENGINE_NAME,
    BanditEngine,
    CodeQLEngine,
    DependencyCheckEngine,
    GitleaksEngine,
    RetireEngine,
    SemgrepEngine,
    SpotBugsEngine,
    TrivyEngine,
    TrufflehogEngine,
)

logger = logging.getLogger(__name__)

# 「逐引擎明细行的 engine_name」→「finding.engine 短名」映射(FEAT-011 去重列)。
# 由来:record_engine_run 存的 engine_name,工具引擎是类名(getattr(engine,
# "engine_name") 为 None → fallback type(engine).__name__),AI 引擎是短名
# (AIEngine 显式设 self.engine_name)。而 FindingRow.engine 一律短名。所以按引擎
# 聚合的 distinct finding 数(键=短名)要回填到明细行(键=engine_name)时,工具引擎
# 需此映射;AI 短名走 .get(x, x) 恒等 fallback;finding_review / risk_classify
# 无对应 finding,查不到 → distinct=None。用 .__name__ 派生,类改名自动同步。
_ENGINE_SHORT_BY_RUN_NAME: dict[str, str] = {
    TrivyEngine.__name__: TRIVY_ENGINE_NAME,
    SemgrepEngine.__name__: SEMGREP_ENGINE_NAME,
    BanditEngine.__name__: BANDIT_ENGINE_NAME,
    CodeQLEngine.__name__: CODEQL_ENGINE_NAME,
    DependencyCheckEngine.__name__: DEPENDENCY_CHECK_ENGINE_NAME,
    SpotBugsEngine.__name__: SPOTBUGS_ENGINE_NAME,
    TrufflehogEngine.__name__: TRUFFLEHOG_ENGINE_NAME,
    GitleaksEngine.__name__: GITLEAKS_ENGINE_NAME,
    RetireEngine.__name__: RETIRE_ENGINE_NAME,
}

router = APIRouter(prefix="/admin", dependencies=[Depends(require_admin_token)])

# Strong refs to in-flight DAST background tasks so the event loop doesn't
# garbage-collect them mid-run (asyncio only holds weak refs). Discarded on
# completion by _dast_task_done, which also surfaces any escaped exception.
_DAST_TASKS: set[asyncio.Task] = set()


def _dast_task_done(task: asyncio.Task) -> None:
    _DAST_TASKS.discard(task)
    if not task.cancelled() and task.exception() is not None:
        logger.error("DAST background task crashed", exc_info=task.exception())



# ── Pydantic response models ─────────────────────────────────────────


class VerdictInfo(BaseModel):
    """Current AI/human verdict on a finding (FindingVerdictRow, is_current).

    Lets the console downweight or badge findings the review pass judged —
    notably medium/low-confidence false positives, which stay `open` but
    should rank below un-refuted findings (FEAT-004 confidence tiering).
    """
    verdict: str          # true_positive | false_positive | needs_review
    confidence: str       # high | medium | low
    layer: str            # scan | post_process | human
    reasoning: str | None = None


class FindingItem(BaseModel):
    id: int
    service_name: str
    engine: str
    rule_id: str
    severity: str
    file_path: str | None
    line_number: int | None
    message: str | None
    cwe_id: str | None
    cve_id: str | None
    status: str
    closed_reason: str | None
    closed_at: datetime | None
    closed_by: str | None
    closed_note: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    first_seen_sha: str | None
    last_seen_sha: str | None
    # 该 finding 最后一次被观测到的 scan run —— 控制台「按最近 N 次扫描分组」需要它做分组键
    # (同一 sha 可能被多次扫描,sha 无法区分扫描次数,故必须用 run id)
    last_seen_scan_run_id: int | None
    finding_group_id: int | None
    interface_id: int | None
    current_verdict: VerdictInfo | None = None


class FindingDetail(FindingItem):
    raw_output: dict | list | None = None
    verifier: dict | None = None   # extracted from raw_output['verifier']


class FindingsListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[FindingItem]


class TriageRequest(BaseModel):
    action: Literal[
        "fp", "fixed", "wontfix", "suppressed", "duplicate", "reopen",
    ]
    reason: str | None = Field(
        default=None,
        description="Free-text note. For 'fp', this is the most useful "
                    "field — feeds back into AI prompt next scan.",
    )
    by: str | None = Field(default=None, description="Who triaged (default: 'admin')")


class TriageResponse(BaseModel):
    ok: bool
    finding_id: int
    new_status: str
    new_closed_reason: str | None


class ServiceSummary(BaseModel):
    name: str
    project: str | None   # 多项目归属(FEAT-025);DB 组装的服务必有,纯 YAML 注入为 None
    repo_url: str
    ref: str
    language: str | list[str]
    framework: str | None
    open_findings: int
    closed_findings: int
    last_scan_at: datetime | None
    last_scan_status: str | None


class ScanRunItem(BaseModel):
    id: int
    service_name: str
    sha: str
    started_at: datetime
    finished_at: datetime | None
    status: str
    engines_completed: list[str]
    phases_completed: dict
    resume_count: int
    current_stage: str | None = None
    last_heartbeat: datetime | None = None
    # 触发来源(FEAT:扫描任务触发来源记录)。存量行为 None。
    trigger_type: str | None = None       # push / merge_request / manual
    trigger_actor: str | None = None
    trigger_ref: str | None = None
    trigger_mr_iid: int | None = None
    triggered_at: datetime | None = None


class TriggerScanRequest(BaseModel):
    service: str
    # Branch/ref to scan. None → use the service's manifest-configured `ref`
    # (so per-service branch config, e.g. sts=dev, is respected). Explicit
    # value overrides for a one-off scan.
    ref: str | None = None
    sha: str | None = None     # Optional; if omitted, server picks HEAD
    review: bool | None = Field(
        default=None,
        description="Opt into the AI post-process finding review (DISC-002) "
                    "for THIS scan. None → use server default "
                    "(AI_FINDING_REVIEW_ENABLED).",
    )


class TriggerScanResponse(BaseModel):
    task_id: str
    service: str
    sha: str
    accepted: bool


class StatsResponse(BaseModel):
    total_findings: int
    by_severity: dict[str, int]
    by_engine: dict[str, int]
    by_status: dict[str, int]
    services_count: int
    last_scan_at: datetime | None


# ── helpers ──────────────────────────────────────────────────────────


def _row_to_item(
    row: FindingRow, verdict: VerdictInfo | None = None,
) -> FindingItem:
    return FindingItem(
        id=row.id,
        service_name=row.service_name,
        engine=row.engine,
        rule_id=row.rule_id,
        severity=row.severity,
        file_path=row.file_path,
        line_number=row.line_number,
        message=row.message,
        cwe_id=row.cwe_id,
        cve_id=row.cve_id,
        status=row.status,
        closed_reason=row.closed_reason,
        closed_at=row.closed_at,
        closed_by=row.closed_by,
        closed_note=row.closed_note,
        first_seen_at=row.first_seen_at,
        last_seen_at=row.last_seen_at,
        first_seen_sha=row.first_seen_sha,
        last_seen_sha=row.last_seen_sha,
        last_seen_scan_run_id=row.last_seen_scan_run_id,
        finding_group_id=row.finding_group_id,
        interface_id=row.interface_id,
        current_verdict=verdict,
    )


async def _current_verdicts(
    session, finding_ids: list[int],
) -> dict[int, VerdictInfo]:
    """Batch-load the current verdict for each finding id (one query)."""
    if not finding_ids:
        return {}
    rows = (await session.scalars(
        select(FindingVerdictRow).where(
            FindingVerdictRow.finding_id.in_(finding_ids),
            FindingVerdictRow.is_current.is_(True),
        )
    )).all()
    return {
        v.finding_id: VerdictInfo(
            verdict=v.verdict, confidence=v.confidence,
            layer=v.layer, reasoning=v.reasoning,
        )
        for v in rows
    }


# ── Findings ─────────────────────────────────────────────────────────


@router.get("/findings", response_model=FindingsListResponse)
async def list_findings(
    sessions: SessionFactoryDep,
    service: str | None = Query(default=None),
    project: str | None = Query(default=None, description="filter to one project (FEAT-025)"),
    severity: str | None = Query(default=None,
        description="CRITICAL | HIGH | MEDIUM | LOW"),
    status_filter: str | None = Query(default=None, alias="status",
        description="open | closed"),
    engine: str | None = Query(default=None),
    rule_prefix: str | None = Query(default=None,
        description="Match findings whose rule_id startswith this string"),
    recent_runs: int | None = Query(default=None, ge=1, le=20,
        description="仅返回最近 N 次扫描(按 started_at)里出现过的 finding;"
                    "需与 service 同时给出,否则忽略"),
    scan_run_id: int | None = Query(default=None,
        description="仅返回该次扫描真实产出(观测到)的 finding(join "
                    "finding_scan_runs)。与 recent_runs 互斥优先:给了此参数就"
                    "按单次扫描产出过滤,不再套用 recent_runs 窗口"),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    sort: str = Query(default="-id",
        description="-id (newest first, default) | id | severity | last_seen_at"),
) -> FindingsListResponse:
    """List findings with filters + pagination. Used by the console's main
    triage table view."""
    async with sessions() as session:
        # Base query for filtered rows
        stmt = select(FindingRow)
        count_stmt = select(func.count(FindingRow.id))
        if service:
            stmt = stmt.where(FindingRow.service_name == service)
            count_stmt = count_stmt.where(FindingRow.service_name == service)
        if project:
            stmt = stmt.where(FindingRow.project == project)
            count_stmt = count_stmt.where(FindingRow.project == project)
        if severity:
            stmt = stmt.where(FindingRow.severity == severity.upper())
            count_stmt = count_stmt.where(FindingRow.severity == severity.upper())
        if status_filter:
            stmt = stmt.where(FindingRow.status == status_filter)
            count_stmt = count_stmt.where(FindingRow.status == status_filter)
        if engine:
            stmt = stmt.where(FindingRow.engine == engine)
            count_stmt = count_stmt.where(FindingRow.engine == engine)
        if rule_prefix:
            stmt = stmt.where(FindingRow.rule_id.startswith(rule_prefix))
            count_stmt = count_stmt.where(FindingRow.rule_id.startswith(rule_prefix))
        # 「某次扫描真实产出」过滤(方案 C):join 观测表,只保留在该 run 被观测到的
        # finding。给了 scan_run_id 就走单次扫描口径,与 recent_runs 窗口互斥(下面
        # 用 elif 短路)。这是「按扫描次数看真实产出」的精确来源,不依赖 last_seen。
        if scan_run_id is not None:
            observed = (
                select(FindingScanRunRow.finding_id)
                .where(FindingScanRunRow.scan_run_id == scan_run_id)
            )
            stmt = stmt.where(FindingRow.id.in_(observed))
            count_stmt = count_stmt.where(FindingRow.id.in_(observed))
        # 「最近 N 次扫描」过滤:一条 finding 出现在最近 N 次扫描之一,等价于它
        # 最后一次被观测到的 run(last_seen_scan_run_id)落在「该服务最近 N 个
        # 真正产出过 finding 的 run」内。为什么不按 started_at 取字面最近 N 个
        # run:失败/超时/空扫的 run 不会成为任何 finding 的 last_seen_scan_run_id,
        # 若把它们计入名额,最近几次扫描一失败列表就空了。故名额只在「被 finding
        # 引用过的 run」里数,失败扫描自动不占位。仅当 service + recent_runs 同时给出时生效。
        elif service and recent_runs:
            # 该服务下、确实被某条 finding 引用过的 run(即真正产出过结果的扫描)
            producing_runs = (
                select(FindingRow.last_seen_scan_run_id)
                .where(
                    FindingRow.service_name == service,
                    FindingRow.last_seen_scan_run_id.is_not(None),
                )
            )
            # 名额必须与当前筛选口径一致:只数「产出过匹配当前筛选的 finding」的 run。
            # 否则譬如 AI-only 视图(rule_prefix=ai/)会把只产出 SCA 结果的 run 也计入
            # 名额,最近几次扫描一旦无 AI 命中就整列表空掉,与用户「看最近 3 次 AI 结果」相悖。
            if severity:
                producing_runs = producing_runs.where(
                    FindingRow.severity == severity.upper())
            if status_filter:
                producing_runs = producing_runs.where(
                    FindingRow.status == status_filter)
            if engine:
                producing_runs = producing_runs.where(
                    FindingRow.engine == engine)
            if rule_prefix:
                producing_runs = producing_runs.where(
                    FindingRow.rule_id.startswith(rule_prefix))
            recent_ids = (
                select(ScanRunRow.id)
                .where(
                    ScanRunRow.service_name == service,
                    ScanRunRow.id.in_(producing_runs),
                )
                .order_by(ScanRunRow.started_at.desc())
                .limit(recent_runs)
            )
            stmt = stmt.where(FindingRow.last_seen_scan_run_id.in_(recent_ids))
            count_stmt = count_stmt.where(
                FindingRow.last_seen_scan_run_id.in_(recent_ids)
            )

        # Sort
        sort_col = {
            "id":            FindingRow.id,
            "-id":           FindingRow.id.desc(),
            "severity":      FindingRow.severity,
            "-severity":     FindingRow.severity.desc(),
            "last_seen_at":  FindingRow.last_seen_at,
            "-last_seen_at": FindingRow.last_seen_at.desc(),
        }.get(sort, FindingRow.id.desc())
        stmt = stmt.order_by(sort_col).limit(limit).offset(offset)

        total = (await session.execute(count_stmt)).scalar_one()
        rows = (await session.scalars(stmt)).all()
        verdicts = await _current_verdicts(session, [r.id for r in rows])

    return FindingsListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[_row_to_item(r, verdicts.get(r.id)) for r in rows],
    )


@router.get("/findings/{finding_id}", response_model=FindingDetail)
async def get_finding(
    finding_id: int,
    sessions: SessionFactoryDep,
) -> FindingDetail:
    """Fetch a single finding with full raw_output + verifier reasoning.
    Used by the console's drilldown view."""
    async with sessions() as session:
        row = (await session.scalars(
            select(FindingRow).where(FindingRow.id == finding_id)
        )).first()
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
        verdicts = await _current_verdicts(session, [row.id])
    item = _row_to_item(row, verdicts.get(row.id))
    raw = row.raw_output if isinstance(row.raw_output, (dict, list)) else None
    verifier = None
    if isinstance(raw, dict):
        verifier = raw.get("verifier")
    return FindingDetail(
        **item.model_dump(),
        raw_output=raw,
        verifier=verifier if isinstance(verifier, dict) else None,
    )


@router.post(
    "/findings/{finding_id}/triage",
    response_model=TriageResponse,
)
async def triage(
    finding_id: int,
    payload: TriageRequest,
    sessions: SessionFactoryDep,
) -> TriageResponse:
    """Mark a finding as fp / fixed / wontfix / etc.

    `fp` flows back into the AI engine's HARD CONSTRAINTS next scan via
    `build_ai_context._fetch_historical_fp_bullets()` — the operator's
    `reason` is what AI sees, so write it as if AI is the audience.
    """
    async with sessions() as session:
        # 404 if missing
        row = (await session.scalars(
            select(FindingRow).where(FindingRow.id == finding_id)
        )).first()
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")

        if payload.action == "reopen":
            await reopen_finding(session, finding_id=finding_id)
        else:
            await close_finding(
                session,
                finding_id=finding_id,
                reason=payload.action,  # type: ignore[arg-type]
                by=payload.by or "admin",
                note=payload.reason,
            )
        await session.commit()

        # Re-read to return current state
        row = (await session.scalars(
            select(FindingRow).where(FindingRow.id == finding_id)
        )).first()

    return TriageResponse(
        ok=True,
        finding_id=finding_id,
        new_status=row.status if row else "unknown",
        new_closed_reason=row.closed_reason if row else None,
    )


# ── Services ─────────────────────────────────────────────────────────


@router.get("/services", response_model=list[ServiceSummary])
async def list_services(
    manifest: ManifestDep,
    sessions: SessionFactoryDep,
    project: str | None = Query(default=None,
        description="filter to one project (FEAT-025);不传=全部项目"),
) -> list[ServiceSummary]:
    """List services declared in the manifest, each with current open/
    closed finding counts and the last scan timestamp."""
    out: list[ServiceSummary] = []
    async with sessions() as session:
        for group in manifest.groups:
            for svc in group.services:
                # project 非空则只列该项目的服务(Service.project)
                if project is not None and svc.project != project:
                    continue
                # finding 计数按 (服务名, 项目) 双约束——服务名可能跨项目重名,
                # 只按 service_name 会把别项目同名服务的 finding 混进来。
                open_n = (await session.execute(
                    select(func.count(FindingRow.id))
                    .where(
                        FindingRow.service_name == svc.name,
                        FindingRow.project == svc.project,
                        FindingRow.status == "open",
                    )
                )).scalar_one()
                closed_n = (await session.execute(
                    select(func.count(FindingRow.id))
                    .where(
                        FindingRow.service_name == svc.name,
                        FindingRow.project == svc.project,
                        FindingRow.status == "closed",
                    )
                )).scalar_one()
                last_run = (await session.scalars(
                    select(ScanRunRow)
                    .where(ScanRunRow.service_name == svc.name)
                    .order_by(ScanRunRow.started_at.desc())
                    .limit(1)
                )).first()
                out.append(ServiceSummary(
                    name=svc.name,
                    project=svc.project,
                    repo_url=svc.repo_url,
                    ref=svc.ref,
                    language=svc.language,
                    framework=svc.framework,
                    open_findings=open_n,
                    closed_findings=closed_n,
                    last_scan_at=last_run.started_at if last_run else None,
                    last_scan_status=last_run.status if last_run else None,
                ))
    return out


@router.get(
    "/services/{name}/scan-runs",
    response_model=list[ScanRunItem],
)
async def list_scan_runs(
    name: str,
    sessions: SessionFactoryDep,
    limit: int = Query(default=20, ge=1, le=200),
) -> list[ScanRunItem]:
    """Scan history for one service. Console uses this for the
    timeline / status panel."""
    async with sessions() as session:
        rows = (await session.scalars(
            select(ScanRunRow)
            .where(ScanRunRow.service_name == name)
            .order_by(ScanRunRow.started_at.desc())
            .limit(limit)
        )).all()
    return [
        ScanRunItem(
            id=r.id,
            service_name=r.service_name,
            sha=r.sha,
            started_at=r.started_at,
            finished_at=r.finished_at,
            status=r.status,
            engines_completed=list(r.engines_completed or []),
            phases_completed=dict(r.phases_completed or {}),
            resume_count=r.resume_count or 0,
            current_stage=r.current_stage,
            last_heartbeat=r.last_heartbeat,
            trigger_type=r.trigger_type,
            trigger_actor=r.trigger_actor,
            trigger_ref=r.trigger_ref,
            trigger_mr_iid=r.trigger_mr_iid,
            triggered_at=r.triggered_at,
        )
        for r in rows
    ]


class FindingRunItem(BaseModel):
    """一次扫描 + 它「真实产出」的(匹配筛选的)finding 条数。"""
    scan_run_id: int
    started_at: datetime
    status: str
    count: int


@router.get(
    "/services/{name}/finding-runs",
    response_model=list[FindingRunItem],
)
async def list_finding_runs(
    name: str,
    sessions: SessionFactoryDep,
    rule_prefix: str | None = Query(default=None,
        description="只统计 rule_id 以此开头的 finding(如 ai/ 只看 AI 结果)"),
    severity: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    engine: str | None = Query(default=None),
    limit: int = Query(default=3, ge=1, le=20),
) -> list[FindingRunItem]:
    """某服务最近 N 次扫描 + 每次(匹配筛选的)去重产出条数,用于 Findings 标签的
    扫描切换 pill。

    口径(与「扫描历史」对齐):列出「有匹配产出的 run」∪「已完成的 run」——
    - count = 该 run 观测到的、匹配筛选的 distinct finding 数(finding_scan_runs 观测表);
    - completed 但零产出的 run 也列(count=0,如刚扫完没新发现的批次);
    - failed 但失败前已写库并观测到 finding 的 run 也列(count>0);
    - aborted / 失败且零产出的 run 不列(排除噪声)。
    """
    async with sessions() as session:
        # 筛选条件下沉到 LEFT JOIN 的 ON —— 放 WHERE 会把 outerjoin 退化成 inner,
        # 零产出/失败的 run 就被过滤掉了(正是本次要保留的 completed 零产出批次)。
        finding_on = [FindingRow.id == FindingScanRunRow.finding_id]
        if rule_prefix:
            finding_on.append(FindingRow.rule_id.startswith(rule_prefix))
        if severity:
            finding_on.append(FindingRow.severity == severity.upper())
        if status_filter:
            finding_on.append(FindingRow.status == status_filter)
        if engine:
            finding_on.append(FindingRow.engine == engine)
        stmt = (
            select(
                ScanRunRow.id,
                ScanRunRow.started_at,
                ScanRunRow.status,
                # LEFT JOIN 后未匹配的 finding 为 NULL,不计入 distinct → 零产出自然为 0
                func.count(func.distinct(FindingRow.id)),
            )
            .select_from(ScanRunRow)
            .outerjoin(
                FindingScanRunRow,
                FindingScanRunRow.scan_run_id == ScanRunRow.id,
            )
            .outerjoin(FindingRow, and_(*finding_on))
            .where(ScanRunRow.service_name == name)
            # 保留「有匹配产出的 run(含失败前已写库的)」+「已完成的 run(含零产出)」
            .where(or_(FindingRow.id.isnot(None), ScanRunRow.status == "completed"))
            .group_by(
                ScanRunRow.id, ScanRunRow.started_at, ScanRunRow.status,
            )
            .order_by(ScanRunRow.started_at.desc())
            .limit(limit)
        )
        rows = (await session.execute(stmt)).all()
    return [
        FindingRunItem(
            scan_run_id=r[0], started_at=r[1], status=r[2], count=r[3],
        )
        for r in rows
    ]


class StageStatus(BaseModel):
    """One row of the scan-progress checklist, with an authoritative status.

    The frontend renders these literally (done=✓, failed=✗ at the stopping
    stage, running=spinner, pending=dim) — it must NOT infer completion on its
    own, which is what produced the "timed_out yet every stage ✓" contradiction.
    """
    key: str                       # canonical stage id
    label: str                     # human label (matches the console)
    status: str                    # done | running | failed | pending


# Canonical stage order + labels. `engine:<name>` collapses to `engine_scan`;
# `interface_risk_classification` (the phases_completed key) and the
# `risk_classification` current_stage string both map to `risk_classification`.
_STAGE_ORDER: list[tuple[str, str]] = [
    ("source_fetch", "拉取源码"),
    ("extract_interfaces", "提取接口"),
    ("upsert_interfaces", "写入接口"),
    ("dependency_analysis", "依赖分析"),
    ("artifact_discovery", "制品发现"),
    ("knowledge", "知识摄取"),
    ("risk_classification", "接口风险分级"),
    ("engine_scan", "引擎扫描"),
    ("corroboration", "跨引擎互证"),
    ("finding_review", "AI 复核"),
    ("cross_service_links", "跨服务调用拓扑"),
    ("system_profile", "系统画像"),
]
_TERMINAL_FAILED = {"failed", "timed_out", "aborted", "interrupted"}


def _canonical_stage(current_stage: str | None) -> str | None:
    """Map a raw current_stage string to its canonical key (or None)."""
    if not current_stage:
        return None
    if current_stage.startswith("engine:"):
        return "engine_scan"
    if current_stage == "interface_risk_classification":
        return "risk_classification"
    return current_stage


def build_stage_statuses(
    status: str, current_stage: str | None,
) -> list[StageStatus]:
    """Authoritative per-stage checklist, consistent with the run's status.

    - completed → every stage `done`.
    - running   → stages before current_stage `done`, current `running`,
                  the rest `pending`.
    - failed/timed_out/aborted/interrupted → stages before the stopping stage
      `done`, the stopping stage (current_stage) `failed`, the rest `pending`.
      This is what fixes the contradiction: a run that died at `engine:ai_sonnet`
      shows 引擎扫描 as failed and 跨引擎互证 / AI 复核 as pending, NOT ✓.

    When we can't locate the current stage (terminal row with no/unknown
    current_stage) we can't claim any stage finished → all `pending`.
    """
    canon = _canonical_stage(current_stage)
    idx = next(
        (i for i, (k, _) in enumerate(_STAGE_ORDER) if k == canon), None,
    )
    out: list[StageStatus] = []
    for i, (key, label) in enumerate(_STAGE_ORDER):
        if status == "completed":
            st = "done"
        elif idx is None:
            st = "pending"
        elif i < idx:
            st = "done"
        elif i == idx:
            st = "running" if status == "running" else "failed"
        else:
            st = "pending"
        out.append(StageStatus(key=key, label=label, status=st))
    return out


class ScanRunDetail(ScanRunItem):
    """单次扫描的完整详情(FEAT-011)—— 控制台点服务名看"当前扫描过程"。

    在 ScanRunItem 基础上补:存活(距上次心跳秒数)、发现总数、逐引擎明细
    (复用成本接口的 EngineRunDetail)。live 与已完成的运行都用这个形状。
    """
    seconds_since_heartbeat: float | None = None
    # How long the in-flight stage/engine (current_stage) has been running, in
    # seconds. None when the run isn't running or has no stage timestamp. Lets
    # the console show "ai_sonnet 已运行 8h25m" — the per-engine elapsed is only
    # recorded once an engine finishes, so this is the only live timer for the
    # engine currently executing.
    current_stage_elapsed_seconds: float | None = None
    # Authoritative progress checklist (see build_stage_statuses). Render this
    # literally instead of inferring ✓ from status — that inference is what made
    # a timed_out run show every stage completed.
    stages: list[StageStatus] = []
    findings_count: int = 0
    by_engine: list["EngineRunDetail"] = []


@router.get(
    "/services/{name}/scan-runs/{run_id}",
    response_model=ScanRunDetail,
)
async def get_scan_run(
    name: str,
    run_id: int,
    sessions: SessionFactoryDep,
) -> ScanRunDetail:
    """单次扫描运行详情 + 逐引擎明细(FEAT-011)。

    控制台点服务名进详情页后,对当前(或任一)运行轮询此接口拿实时进度:
    `current_stage`(正在执行的阶段)、`phases_completed`(阶段时间线)、
    `last_heartbeat`/`seconds_since_heartbeat`(存活)、`by_engine`(每引擎
    耗时/token/发现数/状态)。
    """
    async with sessions() as session:
        run = (await session.scalars(
            select(ScanRunRow).where(
                ScanRunRow.id == run_id,
                ScanRunRow.service_name == name,
            )
        )).first()
        if run is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND,
                f"scan run {run_id} not found for service '{name}'",
            )
        eng_rows = (await session.scalars(
            select(ScanEngineRunRow)
            .where(ScanEngineRunRow.scan_run_id == run_id)
        )).all()
        # 本次扫描每个引擎去重后的 distinct finding 数(FEAT-011)。数据源
        # finding_scan_runs 观测表(每 upsert 一次登记一行,(finding,run) 唯一),
        # 按 findings.engine(短名)分组,与 Findings 批次 pill 同口径。与逐引擎
        # 明细的 findings_count(去重前原始产出)并列展示,消除「发现 15 但只 1 条」
        # 的口径困惑。
        distinct_rows = (await session.execute(
            select(
                FindingRow.engine,
                func.count(func.distinct(FindingScanRunRow.finding_id)),
            )
            .join(FindingRow, FindingRow.id == FindingScanRunRow.finding_id)
            .where(FindingScanRunRow.scan_run_id == run_id)
            .group_by(FindingRow.engine)
        )).all()
    distinct_by_short: dict[str, int] = {eng: cnt for eng, cnt in distinct_rows}

    by_engine = [
        EngineRunDetail(
            engine=er.engine_name,
            input_tokens=er.input_tokens,
            output_tokens=er.output_tokens,
            total_tokens=(er.input_tokens or 0) + (er.output_tokens or 0),
            elapsed_seconds=round(er.elapsed_seconds, 2),
            findings=er.findings_count,
            # engine_name(工具引擎=类名 / AI=短名)映射到 finding.engine 短名后取
            # distinct;无对应 finding 的伪引擎(finding_review/risk_classify)→ None。
            distinct_findings=distinct_by_short.get(
                _ENGINE_SHORT_BY_RUN_NAME.get(er.engine_name, er.engine_name)
            ),
            model=er.model,
            status=er.status,
            finished_at=er.finished_at,
        )
        for er in sorted(
            eng_rows, key=lambda e: e.elapsed_seconds, reverse=True,
        )
    ]
    since_hb: float | None = None
    stage_elapsed: float | None = None
    if run.status == "running":
        now = datetime.now()
        if run.last_heartbeat is not None:
            since_hb = max(0.0, (now - run.last_heartbeat).total_seconds())
        if run.current_stage_started_at is not None:
            stage_elapsed = max(
                0.0, (now - run.current_stage_started_at).total_seconds()
            )

    return ScanRunDetail(
        id=run.id,
        service_name=run.service_name,
        sha=run.sha,
        started_at=run.started_at,
        finished_at=run.finished_at,
        status=run.status,
        engines_completed=list(run.engines_completed or []),
        phases_completed=dict(run.phases_completed or {}),
        resume_count=run.resume_count or 0,
        current_stage=run.current_stage,
        last_heartbeat=run.last_heartbeat,
        trigger_type=run.trigger_type,
        trigger_actor=run.trigger_actor,
        trigger_ref=run.trigger_ref,
        trigger_mr_iid=run.trigger_mr_iid,
        triggered_at=run.triggered_at,
        seconds_since_heartbeat=since_hb,
        current_stage_elapsed_seconds=stage_elapsed,
        stages=build_stage_statuses(run.status, run.current_stage),
        findings_count=sum(e.findings for e in by_engine),
        by_engine=by_engine,
    )


# ── Source-code cache (FEAT-012) ─────────────────────────────────────


class SourceCacheItem(BaseModel):
    """One cached pulled-code checkout for a service."""
    sha: str
    ready: bool
    pulled_at: datetime | None
    size_bytes: int
    is_last_scanned: bool = False


class EvictCacheResponse(BaseModel):
    sha: str
    cache_deleted: bool
    cleared: dict[str, int]   # {ai_plan_runs, interface_risk_runs, scan_runs}


def _lookup_service(manifest, name: str):
    for group in manifest.groups:
        for s in group.services:
            if s.name == name:
                return s
    return None


@router.get(
    "/services/{name}/source-cache",
    response_model=list[SourceCacheItem],
)
async def list_source_cache(
    name: str,
    manifest: ManifestDep,
    sessions: SessionFactoryDep,
) -> list[SourceCacheItem]:
    """Cached pulled-code SHAs for a service (FEAT-012). Console shows these
    so an operator can evict a stale checkout and force a fresh pull."""
    svc = _lookup_service(manifest, name)
    if svc is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, f"service '{name}' not in manifest",
        )
    # Filesystem walk off the event loop.
    entries = await asyncio.to_thread(cached_shas, svc.repo_url)

    # Mark whichever cached sha the most recent scan run used.
    async with sessions() as session:
        last = (await session.scalars(
            select(ScanRunRow.sha)
            .where(ScanRunRow.service_name == name)
            .order_by(ScanRunRow.started_at.desc())
            .limit(1)
        )).first()

    return [
        SourceCacheItem(
            sha=e["sha"],
            ready=e["ready"],
            pulled_at=datetime.fromtimestamp(e["pulled_at"]) if e["pulled_at"] else None,
            size_bytes=e["size_bytes"],
            is_last_scanned=(e["sha"] == last),
        )
        for e in entries
    ]


@router.delete(
    "/services/{name}/source-cache/{sha}",
    response_model=EvictCacheResponse,
)
async def evict_source_cache(
    name: str,
    sha: str,
    manifest: ManifestDep,
    sessions: SessionFactoryDep,
) -> EvictCacheResponse:
    """Evict one cached checkout + clear that sha's resume/checkpoint state
    (ai_plan_runs / interface_risk_runs / scan_runs) so the next scan re-pulls
    and re-scans from scratch (FEAT-012). Findings are kept (dedup on rescan).

    NOTE: re-pulling then needs a resolvable project_id — set
    GITLAB_ACCESS_TOKEN, else a fresh pull of a now-uncached sha 404s.
    """
    from app.services.scan_resume import purge_run_data

    svc = _lookup_service(manifest, name)
    if svc is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, f"service '{name}' not in manifest",
        )
    cache_deleted = await asyncio.to_thread(evict_cached_sha, svc.repo_url, sha)
    async with sessions() as session:
        cleared = await purge_run_data(session, service_name=name, sha=sha)
        await session.commit()
    logger.info(
        "admin: evicted source cache service=%s sha=%s cache_deleted=%s cleared=%s",
        name, sha[:12], cache_deleted, cleared,
    )
    return EvictCacheResponse(sha=sha, cache_deleted=cache_deleted, cleared=cleared)


# ── Interfaces (one per discovered endpoint) ─────────────────────────


class InterfaceItem(BaseModel):
    id: int
    service_name: str
    http_method: str
    path: str
    handler: str | None
    file_path: str | None
    line_number: int | None
    description: str | None
    business_summary: str | None
    sensitivity: str | None
    op_type: str | None
    risk_level: str | None  # P0 / P1 / P2 / None
    human_locked: bool = False  # 人工编辑过画像 → AI 风险分级不再覆盖
    source: str
    extracted_at: datetime
    findings_count: int = 0
    open_findings_count: int = 0


@router.get(
    "/services/{name}/interfaces",
    response_model=list[InterfaceItem],
)
async def list_service_interfaces(
    name: str,
    sessions: SessionFactoryDep,
    risk_level: str | None = Query(default=None, description="P0/P1/P2"),
) -> list[InterfaceItem]:
    """All HTTP/Feign interfaces discovered for one service, plus
    per-interface findings counts (joins through `finding_interface_links`
    so finding↔interface attribution is honoured even when a finding
    spans a deeper call site)."""
    async with sessions() as session:
        stmt = (
            select(ServiceInterfaceRow)
            .where(ServiceInterfaceRow.service_name == name)
            .order_by(
                ServiceInterfaceRow.risk_level.asc().nulls_last(),
                ServiceInterfaceRow.http_method,
                ServiceInterfaceRow.path,
            )
        )
        if risk_level:
            stmt = stmt.where(ServiceInterfaceRow.risk_level == risk_level)
        rows = (await session.scalars(stmt)).all()

        # Bulk-count linked findings per interface (single query)
        iface_ids = [r.id for r in rows]
        counts: dict[int, tuple[int, int]] = {}
        if iface_ids:
            count_rows = (await session.execute(
                select(
                    FindingInterfaceLinkRow.interface_id,
                    func.count(FindingRow.id),
                    func.sum(
                        func.coalesce(
                            (FindingRow.status == "open").cast(Integer),
                            0,
                        )
                    ),
                )
                .join(
                    FindingRow,
                    FindingRow.id == FindingInterfaceLinkRow.finding_id,
                )
                .where(
                    FindingInterfaceLinkRow.interface_id.in_(iface_ids),
                )
                .group_by(FindingInterfaceLinkRow.interface_id)
            )).all()
            for iid, total, open_n in count_rows:
                counts[iid] = (int(total or 0), int(open_n or 0))

    return [
        InterfaceItem(
            id=r.id,
            service_name=r.service_name,
            http_method=r.http_method,
            path=r.path,
            handler=r.handler,
            file_path=r.file_path,
            line_number=r.line_number,
            description=r.description,
            business_summary=r.business_summary,
            sensitivity=r.sensitivity,
            op_type=r.op_type,
            risk_level=r.risk_level,
            human_locked=r.human_locked,
            source=r.source,
            extracted_at=r.extracted_at,
            findings_count=counts.get(r.id, (0, 0))[0],
            open_findings_count=counts.get(r.id, (0, 0))[1],
        )
        for r in rows
    ]


class InterfaceDetail(InterfaceItem):
    """Single-interface payload — includes the related findings list."""
    findings: list[FindingItem]


@router.get(
    "/interfaces/{interface_id}",
    response_model=InterfaceDetail,
)
async def get_interface(
    interface_id: int,
    sessions: SessionFactoryDep,
) -> InterfaceDetail:
    async with sessions() as session:
        iface = await session.get(ServiceInterfaceRow, interface_id)
        if iface is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND,
                f"interface {interface_id} not found",
            )
        # Findings linked via the join table OR directly via interface_id.
        # Use a 2-step query because Postgres can't DISTINCT a row that
        # contains a `json` column (raw_output): first collect the
        # unique finding ids, then fetch full rows by id.
        id_rows = (await session.scalars(
            select(FindingRow.id)
            .join(
                FindingInterfaceLinkRow,
                FindingInterfaceLinkRow.finding_id == FindingRow.id,
                isouter=True,
            )
            .where(
                (FindingInterfaceLinkRow.interface_id == interface_id)
                | (FindingRow.interface_id == interface_id)
            )
            .distinct()
        )).all()
        if id_rows:
            finding_rows = (await session.scalars(
                select(FindingRow)
                .where(FindingRow.id.in_(list(id_rows)))
                .order_by(FindingRow.severity, FindingRow.id.desc())
            )).all()
        else:
            finding_rows = []

    return InterfaceDetail(
        id=iface.id,
        service_name=iface.service_name,
        http_method=iface.http_method,
        path=iface.path,
        handler=iface.handler,
        file_path=iface.file_path,
        line_number=iface.line_number,
        description=iface.description,
        business_summary=iface.business_summary,
        sensitivity=iface.sensitivity,
        op_type=iface.op_type,
        risk_level=iface.risk_level,
        human_locked=iface.human_locked,
        source=iface.source,
        extracted_at=iface.extracted_at,
        findings_count=len(finding_rows),
        open_findings_count=sum(1 for f in finding_rows if f.status == "open"),
        findings=[
            FindingItem(
                id=f.id,
                service_name=f.service_name,
                engine=f.engine,
                rule_id=f.rule_id,
                severity=f.severity,
                file_path=f.file_path,
                line_number=f.line_number,
                message=f.message,
                cwe_id=f.cwe_id,
                cve_id=f.cve_id,
                status=f.status,
                closed_reason=f.closed_reason,
                closed_at=f.closed_at,
                closed_by=f.closed_by,
                closed_note=f.closed_note,
                first_seen_at=f.first_seen_at,
                last_seen_at=f.last_seen_at,
                first_seen_sha=f.first_seen_sha,
                last_seen_sha=f.last_seen_sha,
                finding_group_id=f.finding_group_id,
                interface_id=f.interface_id,
                last_seen_scan_run_id=f.last_seen_scan_run_id,
            )
            for f in finding_rows
        ],
    )


# ── Scan trigger ─────────────────────────────────────────────────────


@router.post("/scan", response_model=TriggerScanResponse)
async def trigger_scan(
    payload: TriggerScanRequest,
    manifest: ManifestDep,
    coordinator: CoordinatorDep,
    sessions: SessionFactoryDep,
) -> TriggerScanResponse:
    """Trigger an on-demand scan from the console.

    Looks the service up in the manifest, builds a synthetic ChangeEvent
    + ServiceChange, submits to the coordinator. Returns the task id so
    the console can poll status via `/services/{name}/scan-runs`.

    Side effect: any prior `status='running'` rows for this service are
    marked `aborted` *before* dispatch. Why: scan_resume's reuse logic
    would otherwise re-attach the new trigger to a stuck old row,
    collapsing all history into one record (resume_count++). Operators
    pressing "Scan now" expect a fresh row each time so they can compare
    runs.
    """
    svc = None
    for group in manifest.groups:
        for s in group.services:
            if s.name == payload.service:
                svc = s
                break
        if svc:
            break
    if svc is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            f"service '{payload.service}' not in manifest",
        )

    # Abort stale running rows so scan_resume.open_or_resume_run opens
    # a fresh row instead of reusing.
    from sqlalchemy import update as sa_update
    async with sessions() as session:
        result = await session.execute(
            sa_update(ScanRunRow)
            .where(
                ScanRunRow.service_name == svc.name,
                ScanRunRow.status == "running",
            )
            .values(status="aborted", finished_at=datetime.now())
        )
        await session.commit()
        if result.rowcount:
            logger.info(
                "admin: aborted %d stale running run(s) for service=%s "
                "before fresh trigger",
                result.rowcount, svc.name,
            )

    # Synthetic event — admin-triggered scans don't have a real GitLab push.
    # We use `event_type='push'` so it matches existing dispatch logic,
    # but mark the actor as 'admin' so it's distinguishable in logs.
    #
    # Unlike webhooks, we have no payload to source project_id + commit sha
    # from, so resolve them via the GitLab API (needs GITLAB_ACCESS_TOKEN).
    # On failure (no token / lookup error) we degrade to project_id=0 + a
    # unique `manual-<ts>` sha — that only pulls if the sha is already
    # cached, but keeps back-to-back clicks from colliding on dedup_key.
    # Branch to scan: explicit request ref, else the service's manifest ref
    # (default "main"). This is what makes per-service branch config effective
    # for admin/UI triggers (e.g. sts is configured ref=dev).
    scan_ref = payload.ref or svc.ref
    resolved_id, head_sha = await resolve_project(svc.repo_url, scan_ref)
    if resolved_id is None:
        logger.warning(
            "admin scan: could not resolve GitLab project for %s (no token / "
            "lookup failed) — source pull will only work for a cached sha",
            svc.name,
        )
    project_id = resolved_id if resolved_id is not None else 0
    sha = (
        payload.sha
        or head_sha
        or "manual-" + datetime.now().strftime("%Y%m%d%H%M%S%f")
    )
    event = ChangeEvent(
        event_type="push",
        project_id=project_id,
        repo_url=svc.repo_url,
        ref=scan_ref,
        before_sha=None,
        after_sha=sha,
        changed_files=[],
        actor="admin",
        manual=True,   # 控制台手动触发:让 scan_runs.trigger_type 落 'manual'
    )
    sc = ServiceChange(service=svc, scoped_files=[], event=event,
                       review_findings=payload.review)
    task = await coordinator.submit(sc)
    logger.info(
        "admin: triggered scan task=%s service=%s sha=%s",
        task.task_id, payload.service, sha[:12],
    )
    return TriggerScanResponse(
        task_id=task.task_id,
        service=payload.service,
        sha=sha,
        accepted=True,
    )


# ── DAST (active scanning) trigger + history (FEAT-035) ───────────────


class DastScanResponse(BaseModel):
    service: str
    project: str
    accepted: bool


class DastRunItem(BaseModel):
    id: int
    project: str
    service_name: str
    target_url: str | None
    status: str            # running | completed | failed | skipped
    skip_reason: str | None
    engines: list          # [{engine,status,findings,elapsed_seconds,message}]
    findings_total: int
    triggered_by: str | None
    started_at: datetime
    finished_at: datetime | None


class DastRunListResponse(BaseModel):
    total: int
    items: list[DastRunItem]


async def _resolve_service_project(
    session, *, service_name: str, project: str | None,
) -> str:
    """Resolve which project a service belongs to for a DAST trigger.

    If `project` is given, trust it. Otherwise look the name up: exactly one
    match → use it; none → 404; many (same name across projects, ADR-0019) →
    400 asking the caller to disambiguate.
    """
    if project is not None:
        return project
    rows = (await session.scalars(
        select(ServiceRecordRow.project).where(
            ServiceRecordRow.name == service_name
        )
    )).all()
    if not rows:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            f"service '{service_name}' not found in any project",
        )
    if len(set(rows)) > 1:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"service '{service_name}' exists in multiple projects "
            f"({sorted(set(rows))}); specify ?project=",
        )
    return rows[0]


@router.post("/services/{name}/dast-scan", response_model=DastScanResponse)
async def trigger_dast_scan(
    name: str,
    request: Request,
    sessions: SessionFactoryDep,
    project: str | None = Query(default=None,
        description="project the service belongs to (ADR-0019); "
                    "omit if the name is unique across projects"),
) -> DastScanResponse:
    """Trigger an out-of-band DAST scan of a service's running target.

    The scope gate (`resolve_dast_target`) decides authorization inside the
    background task; an unauthorized target still produces a `skipped`
    dast_runs row (with the reason) rather than a silent no-op. Returns the
    dast_run id immediately — poll `GET /services/{name}/dast-runs` for status.
    """
    async with sessions() as session:
        resolved_project = await _resolve_service_project(
            session, service_name=name, project=project,
        )

    # Fire-and-forget background task. Keep a strong reference until done so
    # the loop doesn't garbage-collect it mid-run; log any escape. The run
    # is discoverable via GET /services/{name}/dast-runs (newest first).
    session_factory = request.app.state.session_factory

    async def _run() -> None:
        await run_dast_scan(
            session_factory, project=resolved_project, service_name=name,
            triggered_by="admin",
        )

    task = asyncio.create_task(_run())
    _DAST_TASKS.add(task)
    task.add_done_callback(_dast_task_done)

    logger.info(
        "admin: triggered DAST scan service=%s project=%s",
        name, resolved_project,
    )
    return DastScanResponse(
        service=name, project=resolved_project, accepted=True,
    )


@router.get("/services/{name}/dast-runs", response_model=DastRunListResponse)
async def list_dast_runs(
    name: str,
    sessions: SessionFactoryDep,
    project: str | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=200),
) -> DastRunListResponse:
    """DAST scan history for a service, newest first."""
    async with sessions() as session:
        stmt = select(DastRunRow).where(DastRunRow.service_name == name)
        if project is not None:
            stmt = stmt.where(DastRunRow.project == project)
        rows = (await session.scalars(
            stmt.order_by(DastRunRow.started_at.desc()).limit(limit)
        )).all()
    items = [
        DastRunItem(
            id=r.id, project=r.project, service_name=r.service_name,
            target_url=r.target_url, status=r.status,
            skip_reason=r.skip_reason, engines=list(r.engines or []),
            findings_total=r.findings_total, triggered_by=r.triggered_by,
            started_at=r.started_at, finished_at=r.finished_at,
        )
        for r in rows
    ]
    return DastRunListResponse(total=len(items), items=items)


# ── Stats ────────────────────────────────────────────────────────────


@router.get("/stats", response_model=StatsResponse)
async def stats(
    manifest: ManifestDep,
    sessions: SessionFactoryDep,
    project: str | None = Query(default=None,
        description="filter to one project (FEAT-025);不传=全部项目"),
) -> StatsResponse:
    """Dashboard totals — finding counts grouped by severity, engine,
    and status; plus services count and last-scan timestamp."""
    async with sessions() as session:
        # project 非空则所有 finding 计数按项目隔离(FindingRow.project)
        def _scoped(stmt):
            return stmt.where(FindingRow.project == project) if project else stmt

        total = (await session.execute(
            _scoped(select(func.count(FindingRow.id)))
        )).scalar_one()

        by_severity_rows = (await session.execute(
            _scoped(select(FindingRow.severity, func.count(FindingRow.id)))
            .group_by(FindingRow.severity)
        )).all()
        by_engine_rows = (await session.execute(
            _scoped(select(FindingRow.engine, func.count(FindingRow.id)))
            .group_by(FindingRow.engine)
        )).all()
        by_status_rows = (await session.execute(
            _scoped(select(FindingRow.status, func.count(FindingRow.id)))
            .group_by(FindingRow.status)
        )).all()
        last_scan_stmt = (
            select(ScanRunRow.started_at)
            .order_by(ScanRunRow.started_at.desc())
            .limit(1)
        )
        # 最近扫描时间也按项目过滤(scan_runs.project)
        if project:
            last_scan_stmt = last_scan_stmt.where(ScanRunRow.project == project)
        last_scan = (await session.scalars(last_scan_stmt)).first()

    # 覆盖服务数:manifest 里属于该项目的服务数(Service.project);不传则全部
    services_count = sum(
        1
        for g in manifest.groups
        for s in g.services
        if project is None or s.project == project
    )
    return StatsResponse(
        total_findings=total,
        by_severity={k or "UNKNOWN": v for k, v in by_severity_rows},
        by_engine={k or "unknown": v for k, v in by_engine_rows},
        by_status={k or "unknown": v for k, v in by_status_rows},
        services_count=services_count,
        last_scan_at=last_scan,
    )


# ── Dashboard endpoints (task #184) ──────────────────────────────────


class TrendPoint(BaseModel):
    date: str           # YYYY-MM-DD
    new: int            # findings first-seen on this day
    closed: int         # findings closed on this day
    open_running_total: int   # net open count at end of day


class TrendResponse(BaseModel):
    days: int
    points: list[TrendPoint]


@router.get("/stats/trend", response_model=TrendResponse)
async def stats_trend(
    sessions: SessionFactoryDep,
    days: int = Query(default=7, ge=1, le=90),
    project: str | None = Query(default=None,
        description="filter to one project (FEAT-025)"),
) -> TrendResponse:
    """Per-day finding counts for the last N days (default 7).

    For each day:
      • new          = findings first seen that day
      • closed       = findings closed that day (any reason)
      • open_running_total = net open at end of day

    Used by the dashboard's trend chart. SQLite + Postgres compatible
    (date_trunc / strftime polyfill via Python aggregation).
    """
    from datetime import date, timedelta
    today = date.fromisoformat(datetime.now().date().isoformat())
    start = today - timedelta(days=days - 1)

    async with sessions() as session:
        # project 非空则趋势也按项目隔离(FindingRow.project)
        def _scoped(stmt):
            return stmt.where(FindingRow.project == project) if project else stmt

        # Pull only the relevant rows; aggregation in Python keeps SQL
        # portable (SQLite has no date_trunc, PG does — easier this way).
        new_rows = (await session.scalars(
            _scoped(select(FindingRow.first_seen_at)
            .where(FindingRow.first_seen_at >= datetime.combine(
                start, datetime.min.time())))
        )).all()
        closed_rows = (await session.scalars(
            _scoped(select(FindingRow.closed_at)
            .where(FindingRow.closed_at >= datetime.combine(
                start, datetime.min.time())))
        )).all()
        # Open count at start of window — everything first_seen <= window start AND
        # (still open OR closed > window start).
        # Approximation: total findings first_seen before window − closed before window.
        before_total = (await session.execute(
            _scoped(select(func.count(FindingRow.id))
            .where(FindingRow.first_seen_at < datetime.combine(
                start, datetime.min.time())))
        )).scalar_one()
        before_closed = (await session.execute(
            _scoped(select(func.count(FindingRow.id))
            .where(
                FindingRow.closed_at.is_not(None),
                FindingRow.closed_at < datetime.combine(
                    start, datetime.min.time()),
            ))
        )).scalar_one()
        open_at_window_start = before_total - before_closed

    # Bucket by day in Python
    points: list[TrendPoint] = []
    running = open_at_window_start
    for offset in range(days):
        d = start + timedelta(days=offset)
        d_str = d.isoformat()
        new_n = sum(
            1 for ts in new_rows
            if ts and ts.date() == d
        )
        closed_n = sum(
            1 for ts in closed_rows
            if ts and ts.date() == d
        )
        running += new_n - closed_n
        points.append(TrendPoint(
            date=d_str, new=new_n, closed=closed_n,
            open_running_total=max(0, running),
        ))
    return TrendResponse(days=days, points=points)


class CategoryAggregateItem(BaseModel):
    key: str            # e.g. "owasp_api01_bola" / "CWE-79"
    label: str          # human-friendly label
    count: int
    open: int
    severity_breakdown: dict[str, int]  # {CRITICAL: n, HIGH: n, ...}


class CategoryAggregateResponse(BaseModel):
    dimension: Literal["owasp", "cwe", "engine", "rule_namespace"]
    items: list[CategoryAggregateItem]


@router.get(
    "/categories",
    response_model=CategoryAggregateResponse,
)
async def findings_by_category(
    sessions: SessionFactoryDep,
    dimension: Literal["owasp", "cwe", "engine", "rule_namespace"] = Query(
        default="owasp",
    ),
    service: str | None = Query(default=None),
    project: str | None = Query(default=None,
        description="filter to one project (FEAT-025)"),
    top: int = Query(default=20, ge=1, le=100),
) -> CategoryAggregateResponse:
    """Aggregate findings by a chosen dimension.

    Dimensions:
      • owasp           — rule_id 第 2 段(`owasp_api01_bola`,`owasp_llm01_prompt_injection`)
      • cwe             — `cwe_id` 列
      • engine          — `engine` 列(ai_sonnet, semgrep, ...)
      • rule_namespace  — rule_id 第 1 段(`ai`, `semgrep`, ...)

    Each item: count, open count, severity breakdown. Sorted desc by count.
    """
    async with sessions() as session:
        stmt = select(FindingRow)
        if service:
            stmt = stmt.where(FindingRow.service_name == service)
        if project:
            stmt = stmt.where(FindingRow.project == project)
        rows = (await session.scalars(stmt)).all()

    # Aggregate in Python — keeps logic portable + readable.
    buckets: dict[str, dict] = {}
    for r in rows:
        if dimension == "owasp":
            rid = r.rule_id or ""
            parts = rid.split("/", 2)
            key = parts[1] if len(parts) >= 2 and parts[1].startswith("owasp_") else None
            if key is None:
                continue
            label = key
        elif dimension == "cwe":
            key = r.cwe_id or None
            if key is None:
                continue
            label = key
        elif dimension == "engine":
            key = r.engine or "unknown"
            label = key
        else:  # rule_namespace
            rid = r.rule_id or ""
            key = rid.split("/", 1)[0] or "unknown"
            label = key

        b = buckets.setdefault(key, {
            "label": label, "count": 0, "open": 0,
            "sev": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
        })
        b["count"] += 1
        if r.status == "open":
            b["open"] += 1
        sev = (r.severity or "").upper()
        if sev in b["sev"]:
            b["sev"][sev] += 1

    items = [
        CategoryAggregateItem(
            key=k, label=v["label"], count=v["count"], open=v["open"],
            severity_breakdown=v["sev"],
        )
        for k, v in buckets.items()
    ]
    items.sort(key=lambda x: -x.count)
    return CategoryAggregateResponse(dimension=dimension, items=items[:top])


class VerifierStats(BaseModel):
    total_ai_findings: int       # AI findings that have raw_output['verifier']
    refuted_high: int            # verifier said refuted=true with confidence=high
    refuted_medium: int
    refuted_low: int
    confirmed: int               # verifier said refuted=false
    no_verifier: int             # AI finding without verifier (verify off)
    fp_suppression_rate: float   # refuted_high+medium / total (excl. no_verifier)
    by_category: dict[str, dict[str, int]]   # {owasp_api01: {refuted: n, confirmed: n}}


@router.get("/verifier-stats", response_model=VerifierStats)
async def verifier_stats(
    sessions: SessionFactoryDep,
    service: str | None = Query(default=None),
    project: str | None = Query(default=None,
        description="filter to one project (FEAT-025)"),
) -> VerifierStats:
    """AI verifier 效果统计 — refuted vs confirmed by category, FP suppression rate.

    Sources from `finding_verdicts(layer="scan", is_current)` joined to AI
    findings (engine like 'ai_%'). Findings without a scan verdict (verify
    off, or scanned before verdicts were tabled) fall into `no_verifier`.
    (Replaced the legacy raw_output['verifier'] JSON read — single source of
    truth now lives in finding_verdicts.)
    """
    async with sessions() as session:
        stmt = select(FindingRow).where(FindingRow.engine.like("ai_%"))
        if service:
            stmt = stmt.where(FindingRow.service_name == service)
        if project:
            stmt = stmt.where(FindingRow.project == project)
        rows = (await session.scalars(stmt)).all()
        scan_verdicts = {
            v.finding_id: v
            for v in (await session.scalars(
                select(FindingVerdictRow).where(
                    FindingVerdictRow.finding_id.in_([r.id for r in rows]),
                    FindingVerdictRow.layer == "scan",
                    FindingVerdictRow.is_current.is_(True),
                )
            )).all()
        } if rows else {}

    total = len(rows)
    refuted_h = refuted_m = refuted_l = confirmed = no_verifier = 0
    by_cat: dict[str, dict[str, int]] = {}

    for r in rows:
        v = scan_verdicts.get(r.id)
        if v is None:
            no_verifier += 1
            continue
        refuted = v.verdict == "false_positive"
        confidence = (v.confidence or "").lower()
        if refuted:
            if confidence == "high":
                refuted_h += 1
            elif confidence == "medium":
                refuted_m += 1
            else:
                refuted_l += 1
        else:
            confirmed += 1

        # Category breakdown
        rid = r.rule_id or ""
        parts = rid.split("/", 2)
        cat = parts[1] if len(parts) >= 2 else "misc"
        b = by_cat.setdefault(cat, {"refuted": 0, "confirmed": 0})
        if refuted and confidence in ("high", "medium"):
            b["refuted"] += 1
        elif not refuted:
            b["confirmed"] += 1

    verified_total = refuted_h + refuted_m + refuted_l + confirmed
    rate = ((refuted_h + refuted_m) / verified_total) if verified_total > 0 else 0.0

    return VerifierStats(
        total_ai_findings=total,
        refuted_high=refuted_h,
        refuted_medium=refuted_m,
        refuted_low=refuted_l,
        confirmed=confirmed,
        no_verifier=no_verifier,
        fp_suppression_rate=round(rate, 4),
        by_category=by_cat,
    )


class FindingReviewStats(BaseModel):
    total_reviewed: int                       # findings with a current post_process verdict
    false_positive: int
    true_positive: int
    needs_review: int
    fp_by_confidence: dict[str, int]          # {high, medium, low} among FP verdicts
    auto_closed: int                          # closed_reason=ai_false_positive
    fp_rate: float                            # false_positive / total_reviewed
    by_engine: dict[str, dict[str, int]]      # {semgrep: {reviewed, fp, closed}}


@router.get("/finding-review-stats", response_model=FindingReviewStats)
async def finding_review_stats(
    sessions: SessionFactoryDep,
    service: str | None = Query(default=None),
    project: str | None = Query(default=None,
        description="filter to one project (FEAT-025)"),
) -> FindingReviewStats:
    """AI post-process 复核效果统计(DISC-002 / FEAT-004)。

    读取 `layer=post_process` 的当前裁决,按 verdict / confidence / engine
    聚合,给出 FP 率与自动关闭数。与 `verifier-stats`(scan 层 AI 自证)
    互补——本端点看的是**工具引擎 finding** 的 AI 复核。
    """
    async with sessions() as session:
        stmt = (
            select(FindingVerdictRow, FindingRow)
            .join(FindingRow, FindingRow.id == FindingVerdictRow.finding_id)
            .where(
                FindingVerdictRow.layer == "post_process",
                FindingVerdictRow.is_current.is_(True),
            )
        )
        if service:
            stmt = stmt.where(FindingRow.service_name == service)
        if project:
            stmt = stmt.where(FindingRow.project == project)
        rows = (await session.execute(stmt)).all()

    total = len(rows)
    fp = tp = needs = auto_closed = 0
    fp_conf = {"high": 0, "medium": 0, "low": 0}
    by_engine: dict[str, dict[str, int]] = {}

    for verdict, finding in rows:
        eng = by_engine.setdefault(
            finding.engine or "unknown", {"reviewed": 0, "fp": 0, "closed": 0}
        )
        eng["reviewed"] += 1
        if verdict.verdict == "false_positive":
            fp += 1
            eng["fp"] += 1
            if verdict.confidence in fp_conf:
                fp_conf[verdict.confidence] += 1
        elif verdict.verdict == "true_positive":
            tp += 1
        else:
            needs += 1
        if finding.closed_reason == "ai_false_positive":
            auto_closed += 1
            eng["closed"] += 1

    return FindingReviewStats(
        total_reviewed=total,
        false_positive=fp,
        true_positive=tp,
        needs_review=needs,
        fp_by_confidence=fp_conf,
        auto_closed=auto_closed,
        fp_rate=round(fp / total, 4) if total else 0.0,
        by_engine=by_engine,
    )


# ── Runtime configuration (FEAT-008) ─────────────────────────────────


class ConfigItem(BaseModel):
    key: str
    category: str                 # access | engines | ai | resources | infra
    value: object | None          # current effective value on the settings singleton
    is_overridden: bool           # a row exists in app_config
    requires_restart: bool        # only fully takes effect after a restart
    type: str                     # settings field annotation, for the UI


class EngineItem(BaseModel):
    name: str                     # engine_name (dedup/cost axis)
    display: str
    kind: str                     # sast | cve | secrets | dataflow | ai
    enabled: bool                 # in the active roster (ai_opus gated by dual-pass)
    binary_present: bool          # health: can it actually run here
    optional: bool                # degrades to skipped on missing binary
    config_keys: list[str]        # Settings keys configuring it (in /config, engines group)


class EngineListResponse(BaseModel):
    items: list[EngineItem]


@router.get("/engines", response_model=EngineListResponse)
async def list_engines() -> EngineListResponse:
    """Catalog of scan engines for the console (DISC-004).

    Read-only, global (engines aren't per-project). Derived from the
    declarative engine catalog + live settings — new engines added in code
    (with a catalog entry) appear here automatically. Per-engine parameters
    live in GET/PUT /config (engines group); per-engine cost/runs in
    /cost-stats & /cost-runs aggregated by engine_name.
    """
    from app.services.engines.catalog import build_engine_catalog
    return EngineListResponse(
        items=[EngineItem(**e) for e in build_engine_catalog()]
    )


class ConfigListResponse(BaseModel):
    items: list[ConfigItem]



class ConfigUpdateRequest(BaseModel):
    updates: dict[str, object]
    updated_by: str | None = None


class ConfigUpdateResponse(BaseModel):
    updated: list[str]
    requires_restart: list[str]   # subset of `updated` needing a restart


def _invalidate_scanner(request: Request) -> None:
    """Drop the memoized RealScanner so the next scan rebuilds its engines
    and re-reads the (now-updated) `settings` singleton. No-op if the app
    wasn't wired with an invalidate hook (e.g. tests passing a stub scanner)."""
    invalidate = getattr(request.app.state, "invalidate_scanner", None)
    if callable(invalidate):
        invalidate()


@router.get("/config", response_model=ConfigListResponse)
async def get_config(sessions: SessionFactoryDep) -> ConfigListResponse:
    """List every runtime-configurable setting with its current value.

    Internal platform: values (including tokens/keys) are returned in
    plaintext. `is_overridden` marks fields whose value comes from a DB
    override rather than env/.env; `requires_restart` marks fields that only
    fully take effect after a process restart.
    """
    async with sessions() as session:
        overrides = await config_store.load_overrides(session)
    return ConfigListResponse(
        items=[ConfigItem(**item) for item in config_store.describe(overrides)]
    )


@router.put("/config", response_model=ConfigUpdateResponse)
async def update_config(
    body: ConfigUpdateRequest,
    request: Request,
    sessions: SessionFactoryDep,
) -> ConfigUpdateResponse:
    """Persist + apply config overrides, then invalidate the scanner.

    Validates every key against its Settings field type/constraints
    (all-or-nothing — a bad key/value 400s the whole batch), writes the
    `app_config` rows, pushes the values onto the live `settings` singleton,
    and drops the memoized RealScanner so the next scan rebuilds its engines
    with the new config (no restart needed for hot-reloadable fields).
    """
    if not body.updates:
        raise HTTPException(status_code=400, detail="no updates provided")
    try:
        async with sessions() as session:
            restart_keys = await config_store.set_overrides(
                session, body.updates, updated_by=body.updated_by,
            )
            await session.commit()
    except config_store.ConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Rebuild scanner on next scan so engine-baked config is re-read.
    _invalidate_scanner(request)

    return ConfigUpdateResponse(
        updated=list(body.updates.keys()),
        requires_restart=restart_keys,
    )


@router.delete("/config/{key}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_config(
    key: str,
    request: Request,
    sessions: SessionFactoryDep,
) -> None:
    """Remove an override so the field falls back to env/default.

    The live singleton keeps the last applied value until restart (surfaced
    as requires_restart on GET), but the override row is gone so a restart
    reads env/.env again. 404 if no override exists for the key.
    """
    try:
        async with sessions() as session:
            existed = await config_store.delete_override(session, key)
            await session.commit()
    except config_store.ConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not existed:
        raise HTTPException(status_code=404, detail=f"no override for {key}")

    _invalidate_scanner(request)


# ── Cost stats (FEAT-009) ────────────────────────────────────────────


class EngineCost(BaseModel):
    engine: str
    input_tokens: int
    output_tokens: int
    total_tokens: int
    elapsed_seconds: float
    runs: int                 # number of (scan_run × engine) rows aggregated
    findings: int


class ServiceCost(BaseModel):
    """按服务聚合的成本(FEAT-009 三级下钻·第二级)。

    与 EngineCost 的区别:`runs` 是该服务**去重后的扫描次数**
    (count(distinct scan_run_id)),而非 engine-run 行数——一次扫描跑多个
    引擎只算一次。`last_run_at` 便于前端展示"最近一次扫描时间"。
    """
    service: str
    input_tokens: int
    output_tokens: int
    total_tokens: int
    elapsed_seconds: float
    runs: int                 # 去重扫描次数 count(distinct scan_run_id)
    findings: int
    last_run_at: datetime | None


class CostStats(BaseModel):
    total_input_tokens: int
    total_output_tokens: int
    total_tokens: int
    total_elapsed_seconds: float
    by_engine: list[EngineCost]
    by_service: list[ServiceCost]


@router.get("/cost-stats", response_model=CostStats)
async def cost_stats(
    sessions: SessionFactoryDep,
    service: str | None = Query(default=None),
    days: int | None = Query(default=None, ge=1, le=365),
    project: str | None = Query(default=None,
        description="filter to one project (FEAT-025);经 scan_runs.project 过滤"),
) -> CostStats:
    """Per-engine AI token usage + wall-clock timing (FEAT-009).

    Aggregates `scan_engine_runs` grouped by engine. `service` filters to one
    service; `days` limits to scan runs started within the last N days.
    Token columns are NULL for non-LLM engines (semgrep/trivy/…) — they still
    appear with timing so the console can show per-engine throughput.
    """
    async with sessions() as session:
        stmt = (
            select(
                ScanEngineRunRow.engine_name,
                func.coalesce(func.sum(ScanEngineRunRow.input_tokens), 0),
                func.coalesce(func.sum(ScanEngineRunRow.output_tokens), 0),
                func.coalesce(func.sum(ScanEngineRunRow.elapsed_seconds), 0.0),
                func.count(ScanEngineRunRow.id),
                func.coalesce(func.sum(ScanEngineRunRow.findings_count), 0),
            )
            .group_by(ScanEngineRunRow.engine_name)
        )
        # scan_engine_runs 无 project 列,经 scan_runs join 过滤(project/service/days)
        if service or days or project:
            stmt = stmt.join(
                ScanRunRow, ScanRunRow.id == ScanEngineRunRow.scan_run_id,
            )
            if service:
                stmt = stmt.where(ScanRunRow.service_name == service)
            if project:
                stmt = stmt.where(ScanRunRow.project == project)
            if days:
                cutoff = datetime.now() - timedelta(days=days)
                stmt = stmt.where(ScanRunRow.started_at >= cutoff)
        rows = (await session.execute(stmt)).all()

        # 按服务聚合(三级下钻·第二级)。始终 join scan_runs 才能拿到
        # service_name / started_at;runs 用 distinct scan_run_id 去重,
        # 避免"一次扫描多引擎"被重复计数。过滤条件与上面 by_engine 一致。
        svc_stmt = (
            select(
                ScanRunRow.service_name,
                func.coalesce(func.sum(ScanEngineRunRow.input_tokens), 0),
                func.coalesce(func.sum(ScanEngineRunRow.output_tokens), 0),
                func.coalesce(func.sum(ScanEngineRunRow.elapsed_seconds), 0.0),
                func.count(func.distinct(ScanEngineRunRow.scan_run_id)),
                func.coalesce(func.sum(ScanEngineRunRow.findings_count), 0),
                func.max(ScanRunRow.started_at),
            )
            .join(ScanRunRow, ScanRunRow.id == ScanEngineRunRow.scan_run_id)
            .group_by(ScanRunRow.service_name)
        )
        if service:
            svc_stmt = svc_stmt.where(ScanRunRow.service_name == service)
        if project:
            svc_stmt = svc_stmt.where(ScanRunRow.project == project)
        if days:
            cutoff = datetime.now() - timedelta(days=days)
            svc_stmt = svc_stmt.where(ScanRunRow.started_at >= cutoff)
        svc_rows = (await session.execute(svc_stmt)).all()

    by_engine: list[EngineCost] = []
    tot_in = tot_out = tot_find = 0
    tot_elapsed = 0.0
    for engine, in_tok, out_tok, elapsed, runs, findings in rows:
        # func.coalesce in the query already guarantees non-null aggregates.
        in_tok = int(in_tok)
        out_tok = int(out_tok)
        elapsed = float(elapsed)
        by_engine.append(EngineCost(
            engine=engine,
            input_tokens=in_tok,
            output_tokens=out_tok,
            total_tokens=in_tok + out_tok,
            elapsed_seconds=round(elapsed, 2),
            runs=int(runs),
            findings=int(findings),
        ))
        tot_in += in_tok
        tot_out += out_tok
        tot_elapsed += elapsed
        tot_find += int(findings)

    by_engine.sort(key=lambda e: e.total_tokens, reverse=True)

    # 组装 by_service(第二级下钻)。coalesce 已保证聚合非空。
    by_service: list[ServiceCost] = []
    for svc_name, in_tok, out_tok, elapsed, runs, findings, last_at in svc_rows:
        in_tok = int(in_tok)
        out_tok = int(out_tok)
        by_service.append(ServiceCost(
            service=svc_name,
            input_tokens=in_tok,
            output_tokens=out_tok,
            total_tokens=in_tok + out_tok,
            elapsed_seconds=round(float(elapsed), 2),
            runs=int(runs),
            findings=int(findings),
            last_run_at=last_at,
        ))
    by_service.sort(key=lambda s: s.total_tokens, reverse=True)

    return CostStats(
        total_input_tokens=tot_in,
        total_output_tokens=tot_out,
        total_tokens=tot_in + tot_out,
        total_elapsed_seconds=round(tot_elapsed, 2),
        by_engine=by_engine,
        by_service=by_service,
    )


class EngineRunDetail(BaseModel):
    """一次扫描里某个引擎/阶段的成本明细(三级下钻·第三级的子项)。"""
    engine: str
    input_tokens: int | None
    output_tokens: int | None
    total_tokens: int         # 输入+输出;非 LLM 引擎为 0
    elapsed_seconds: float
    findings: int             # 引擎本次原始产出条数(去重前;多 plan 命中同一指纹会各记一条)
    # 本次扫描该引擎去重后的 distinct finding 数(dedup_key 唯一)。
    # 数据源 finding_scan_runs 观测表,与 Findings 批次 pill 同口径;
    # finding_review / risk_classify 等无对应 finding 的伪引擎为 None。
    distinct_findings: int | None = None
    model: str | None
    status: str               # ok | skipped | error
    finished_at: datetime


class RunCost(BaseModel):
    """一次扫描(scan_run)的成本汇总 + 逐引擎明细(第三级下钻)。

    前端"扫描明细"表每行一条 RunCost:显示这次扫描是**什么时间**
    (started_at)、哪个服务、什么状态;行内展开看 by_engine。
    """
    run_id: int
    service: str
    sha: str
    started_at: datetime
    finished_at: datetime | None
    status: str
    input_tokens: int
    output_tokens: int
    total_tokens: int
    elapsed_seconds: float
    findings: int
    by_engine: list[EngineRunDetail]


@router.get("/cost-runs", response_model=list[RunCost])
async def cost_runs(
    sessions: SessionFactoryDep,
    service: str | None = Query(default=None),
    days: int | None = Query(default=None, ge=1, le=365),
    project: str | None = Query(default=None,
        description="filter to one project (FEAT-025)"),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[RunCost]:
    """单次扫描成本明细(FEAT-009 三级下钻·第三级)。

    返回最近 `limit` 次**有成本记录的**扫描,每次带逐引擎明细。
    `service` 过滤到单个服务;`days` 限制到最近 N 天内开始的扫描。
    按 started_at 倒序——最新的扫描在最前。
    """
    async with sessions() as session:
        # 第一步:挑出"有 engine-run 行"的扫描(否则明细为空没意义),
        # 按开始时间倒序取前 limit 条。用 run 数分页,保证每次扫描的
        # 逐引擎明细完整、不会被行数截断。
        run_stmt = (
            select(ScanRunRow)
            .where(
                ScanRunRow.id.in_(
                    select(ScanEngineRunRow.scan_run_id).distinct(),
                ),
            )
            .order_by(ScanRunRow.started_at.desc())
            .limit(limit)
        )
        if service:
            run_stmt = run_stmt.where(ScanRunRow.service_name == service)
        if project:
            run_stmt = run_stmt.where(ScanRunRow.project == project)
        if days:
            cutoff = datetime.now() - timedelta(days=days)
            run_stmt = run_stmt.where(ScanRunRow.started_at >= cutoff)
        runs = (await session.scalars(run_stmt)).all()
        if not runs:
            return []

        # 第二步:一次性拉取这些扫描的全部 engine-run 行。
        run_ids = [r.id for r in runs]
        eng_rows = (await session.scalars(
            select(ScanEngineRunRow)
            .where(ScanEngineRunRow.scan_run_id.in_(run_ids))
        )).all()

    # 第三步:按 scan_run_id 分组组装。
    grouped: dict[int, list[ScanEngineRunRow]] = {}
    for er in eng_rows:
        grouped.setdefault(er.scan_run_id, []).append(er)

    result: list[RunCost] = []
    for run in runs:  # runs 已按 started_at 倒序
        engines = grouped.get(run.id, [])
        tot_in = sum(er.input_tokens or 0 for er in engines)
        tot_out = sum(er.output_tokens or 0 for er in engines)
        tot_elapsed = sum(er.elapsed_seconds for er in engines)
        tot_find = sum(er.findings_count for er in engines)
        details = [
            EngineRunDetail(
                engine=er.engine_name,
                input_tokens=er.input_tokens,
                output_tokens=er.output_tokens,
                total_tokens=(er.input_tokens or 0) + (er.output_tokens or 0),
                elapsed_seconds=round(er.elapsed_seconds, 2),
                findings=er.findings_count,
                model=er.model,
                status=er.status,
                finished_at=er.finished_at,
            )
            # 单次内逐引擎按耗时降序,方便一眼看出最贵的阶段
            for er in sorted(
                engines, key=lambda e: e.elapsed_seconds, reverse=True,
            )
        ]
        result.append(RunCost(
            run_id=run.id,
            service=run.service_name,
            sha=run.sha,
            started_at=run.started_at,
            finished_at=run.finished_at,
            status=run.status,
            input_tokens=tot_in,
            output_tokens=tot_out,
            total_tokens=tot_in + tot_out,
            elapsed_seconds=round(tot_elapsed, 2),
            findings=tot_find,
            by_engine=details,
        ))
    return result


# ── AI hunt categories (editable AI scan rules — FEAT-017 phase A) ────


class HuntCategoryItem(BaseModel):
    name: str
    enabled: bool
    is_llm_category: bool
    prompt_version: str
    source: str                   # builtin | custom
    sort_order: int
    owasp_refs: list[str]
    cwes: list[str]
    asvs_chapters: list[str]
    updated_at: datetime
    updated_by: str | None


class HuntCategoryDetail(HuntCategoryItem):
    system_prompt: str
    user_prompt_template: str
    skill_subdomains: list[str]
    mitre_attack_techniques: list[str]
    nist_csf_subcategories: list[str]
    d3fend_techniques: list[str]
    skill_keywords: list[str]


class HuntCategoryListResponse(BaseModel):
    total: int
    items: list[HuntCategoryItem]


class HuntCategoryCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    system_prompt: str = Field(min_length=1)
    user_prompt_template: str = Field(min_length=1)
    prompt_version: str = "v1"
    enabled: bool = True
    is_llm_category: bool = False
    skill_subdomains: list[str] = []
    mitre_attack_techniques: list[str] = []
    nist_csf_subcategories: list[str] = []
    d3fend_techniques: list[str] = []
    skill_keywords: list[str] = []
    owasp_refs: list[str] = []
    cwes: list[str] = []
    asvs_chapters: list[str] = []
    updated_by: str | None = None


class HuntCategoryUpdateRequest(BaseModel):
    """Partial update — only the fields present are changed. `name` and
    `source` are immutable; builtins may be edited (prompt/enable) but not
    renamed or converted to custom."""
    enabled: bool | None = None
    system_prompt: str | None = Field(default=None, min_length=1)
    user_prompt_template: str | None = Field(default=None, min_length=1)
    prompt_version: str | None = None
    is_llm_category: bool | None = None
    skill_subdomains: list[str] | None = None
    mitre_attack_techniques: list[str] | None = None
    nist_csf_subcategories: list[str] | None = None
    d3fend_techniques: list[str] | None = None
    skill_keywords: list[str] | None = None
    owasp_refs: list[str] | None = None
    cwes: list[str] | None = None
    asvs_chapters: list[str] | None = None
    sort_order: int | None = None
    updated_by: str | None = None


# Columns a PUT may set (name/source/id/updated_* handled separately).
_HUNT_UPDATABLE = (
    "enabled", "system_prompt", "user_prompt_template", "prompt_version",
    "is_llm_category", "skill_subdomains", "mitre_attack_techniques",
    "nist_csf_subcategories", "d3fend_techniques", "skill_keywords",
    "owasp_refs", "cwes", "asvs_chapters", "sort_order",
)


def _hunt_row_to_detail(row: AiHuntCategoryRow) -> HuntCategoryDetail:
    return HuntCategoryDetail(
        name=row.name,
        enabled=row.enabled,
        is_llm_category=row.is_llm_category,
        prompt_version=row.prompt_version,
        source=row.source,
        sort_order=row.sort_order,
        owasp_refs=list(row.owasp_refs or []),
        cwes=list(row.cwes or []),
        asvs_chapters=list(row.asvs_chapters or []),
        updated_at=row.updated_at,
        updated_by=row.updated_by,
        system_prompt=row.system_prompt,
        user_prompt_template=row.user_prompt_template,
        skill_subdomains=list(row.skill_subdomains or []),
        mitre_attack_techniques=list(row.mitre_attack_techniques or []),
        nist_csf_subcategories=list(row.nist_csf_subcategories or []),
        d3fend_techniques=list(row.d3fend_techniques or []),
        skill_keywords=list(row.skill_keywords or []),
    )


@router.get("/ai/categories", response_model=HuntCategoryListResponse)
async def list_hunt_categories(
    sessions: SessionFactoryDep,
    enabled: bool | None = Query(default=None),
    source: str | None = Query(default=None, description="builtin | custom"),
) -> HuntCategoryListResponse:
    """List the editable AI hunt categories (the AI scan's rule set).

    These drive the AI engine's per-interface scan plans; edits apply on
    the next scan (hot-reload). If the table is empty the engine falls back
    to the built-in code constants, so an empty list here means "not seeded
    yet" (seeding runs on startup)."""
    async with sessions() as session:
        stmt = select(AiHuntCategoryRow)
        if enabled is not None:
            stmt = stmt.where(AiHuntCategoryRow.enabled.is_(enabled))
        if source is not None:
            stmt = stmt.where(AiHuntCategoryRow.source == source)
        stmt = stmt.order_by(
            AiHuntCategoryRow.sort_order, AiHuntCategoryRow.name,
        )
        rows = (await session.scalars(stmt)).all()
    items = [
        HuntCategoryItem(**_hunt_row_to_detail(r).model_dump(
            include=set(HuntCategoryItem.model_fields)
        ))
        for r in rows
    ]
    return HuntCategoryListResponse(total=len(items), items=items)


@router.get("/ai/categories/{name}", response_model=HuntCategoryDetail)
async def get_hunt_category(
    name: str, sessions: SessionFactoryDep,
) -> HuntCategoryDetail:
    async with sessions() as session:
        row = (await session.scalars(
            select(AiHuntCategoryRow).where(AiHuntCategoryRow.name == name)
        )).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"category {name!r} not found")
    return _hunt_row_to_detail(row)


@router.post(
    "/ai/categories", response_model=HuntCategoryDetail,
    status_code=status.HTTP_201_CREATED,
)
async def create_hunt_category(
    payload: HuntCategoryCreateRequest,
    sessions: SessionFactoryDep,
    request: Request,
) -> HuntCategoryDetail:
    """Create a custom AI hunt category (source='custom')."""
    async with sessions() as session:
        exists = (await session.scalars(
            select(AiHuntCategoryRow.id).where(
                AiHuntCategoryRow.name == payload.name
            )
        )).first()
        if exists is not None:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"category {payload.name!r} already exists",
            )
        row = AiHuntCategoryRow(
            name=payload.name,
            enabled=payload.enabled,
            is_llm_category=payload.is_llm_category,
            system_prompt=payload.system_prompt,
            user_prompt_template=payload.user_prompt_template,
            prompt_version=payload.prompt_version,
            skill_subdomains=payload.skill_subdomains,
            mitre_attack_techniques=payload.mitre_attack_techniques,
            nist_csf_subcategories=payload.nist_csf_subcategories,
            d3fend_techniques=payload.d3fend_techniques,
            skill_keywords=payload.skill_keywords,
            owasp_refs=payload.owasp_refs,
            cwes=payload.cwes,
            asvs_chapters=payload.asvs_chapters,
            source="custom",
            sort_order=1000,
            updated_at=datetime.now(),
            updated_by=payload.updated_by,
        )
        session.add(row)
        await session.commit()
        detail = _hunt_row_to_detail(row)
    _invalidate_scanner(request)
    return detail


@router.put("/ai/categories/{name}", response_model=HuntCategoryDetail)
async def update_hunt_category(
    name: str,
    payload: HuntCategoryUpdateRequest,
    sessions: SessionFactoryDep,
    request: Request,
) -> HuntCategoryDetail:
    """Edit a category (builtin or custom). Only supplied fields change.
    Builtins can be edited or disabled but not renamed/deleted."""
    changes = payload.model_dump(exclude_unset=True)
    async with sessions() as session:
        row = (await session.scalars(
            select(AiHuntCategoryRow).where(AiHuntCategoryRow.name == name)
        )).first()
        if row is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND, f"category {name!r} not found",
            )
        for field in _HUNT_UPDATABLE:
            if field in changes:
                setattr(row, field, changes[field])
        row.updated_at = datetime.now()
        if "updated_by" in changes:
            row.updated_by = changes["updated_by"]
        await session.commit()
        detail = _hunt_row_to_detail(row)
    _invalidate_scanner(request)
    return detail


@router.delete("/ai/categories/{name}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_hunt_category(
    name: str, sessions: SessionFactoryDep, request: Request,
) -> None:
    """Delete a custom category. Builtins can't be deleted (disable via
    PUT enabled=false) so they survive re-seeding on restart."""
    async with sessions() as session:
        row = (await session.scalars(
            select(AiHuntCategoryRow).where(AiHuntCategoryRow.name == name)
        )).first()
        if row is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND, f"category {name!r} not found",
            )
        if row.source == "builtin":
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "builtin categories can't be deleted — disable via "
                "PUT {enabled: false}",
            )
        await session.delete(row)
        await session.commit()
    _invalidate_scanner(request)


# ── Service knowledge docs (ingested + classified — FEAT-018 phase C) ──


class KnowledgeDocItem(BaseModel):
    id: int
    service_name: str
    sha: str
    doc_path: str
    source: str                       # convention | ai_detected | manual
    classification: str | None        # ai_context | user_doc | ops_doc
    classification_reason: str | None
    human_edited: bool
    content_hash: str
    content_length: int
    fed_to_ai: bool                   # derived: classification==ai_context
    created_at: datetime


class KnowledgeDocDetail(KnowledgeDocItem):
    content: str


class KnowledgeDocListResponse(BaseModel):
    total: int
    items: list[KnowledgeDocItem]


class KnowledgeCreateRequest(BaseModel):
    sha: str = Field(min_length=1)
    doc_path: str = Field(min_length=1)
    content: str
    classification: str = "ai_context"


class KnowledgeUpdateRequest(BaseModel):
    content: str | None = None
    classification: str | None = None


def _knowledge_detail(row: ServiceKnowledgeDocRow) -> KnowledgeDocDetail:
    cls = row.classification
    return KnowledgeDocDetail(
        id=row.id,
        service_name=row.service_name,
        sha=row.sha,
        doc_path=row.doc_path,
        source=row.source,
        classification=cls,
        classification_reason=row.classification_reason,
        human_edited=row.human_edited,
        content_hash=row.content_hash,
        content_length=len(row.content or ""),
        fed_to_ai=(cls == "ai_context" or cls is None),
        created_at=row.created_at,
        content=row.content,
    )


@router.get(
    "/services/{service_name}/knowledge",
    response_model=KnowledgeDocListResponse,
)
async def list_knowledge_docs(
    service_name: str,
    sessions: SessionFactoryDep,
    sha: str | None = Query(default=None),
    classification: str | None = Query(default=None),
) -> KnowledgeDocListResponse:
    """List a service's ingested knowledge docs (CLAUDE.md / docs/ai / AI-
    detected md), with their classification. Only `ai_context` docs are fed
    to the AI scan (`fed_to_ai`); `user_doc`/`ops_doc` are stored for
    visibility. Optional `sha` / `classification` filters."""
    async with sessions() as session:
        stmt = select(ServiceKnowledgeDocRow).where(
            ServiceKnowledgeDocRow.service_name == service_name,
        )
        if sha is not None:
            stmt = stmt.where(ServiceKnowledgeDocRow.sha == sha)
        if classification is not None:
            stmt = stmt.where(
                ServiceKnowledgeDocRow.classification == classification
            )
        stmt = stmt.order_by(
            ServiceKnowledgeDocRow.sha, ServiceKnowledgeDocRow.doc_path,
        )
        rows = (await session.scalars(stmt)).all()
    items = [
        KnowledgeDocItem(**_knowledge_detail(r).model_dump(
            include=set(KnowledgeDocItem.model_fields)
        ))
        for r in rows
    ]
    return KnowledgeDocListResponse(total=len(items), items=items)


@router.get("/knowledge/{doc_id}", response_model=KnowledgeDocDetail)
async def get_knowledge_doc(
    doc_id: int, sessions: SessionFactoryDep,
) -> KnowledgeDocDetail:
    async with sessions() as session:
        row = await session.get(ServiceKnowledgeDocRow, doc_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"doc {doc_id} not found")
    return _knowledge_detail(row)


@router.post(
    "/services/{service_name}/knowledge",
    response_model=KnowledgeDocDetail,
    status_code=status.HTTP_201_CREATED,
)
async def create_knowledge_doc(
    service_name: str,
    payload: KnowledgeCreateRequest,
    sessions: SessionFactoryDep,
) -> KnowledgeDocDetail:
    """Manually add a knowledge doc for a (service, sha). Marked
    source='manual' + human_edited=True so re-ingestion won't clobber it.
    Unique on (service, sha, doc_path) → 409 on collision. Takes effect on
    the next scan (build_ai_context reads the table)."""
    async with sessions() as session:
        dup = (await session.scalars(
            select(ServiceKnowledgeDocRow.id).where(
                ServiceKnowledgeDocRow.service_name == service_name,
                ServiceKnowledgeDocRow.sha == payload.sha,
                ServiceKnowledgeDocRow.doc_path == payload.doc_path,
            )
        )).first()
        if dup is not None:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"doc {payload.doc_path!r} already exists for "
                f"{service_name}@{payload.sha[:8]}",
            )
        row = ServiceKnowledgeDocRow(
            service_name=service_name,
            sha=payload.sha,
            doc_path=payload.doc_path,
            content=payload.content,
            content_hash=hashlib.sha256(
                payload.content.encode("utf-8")
            ).hexdigest(),
            source="manual",
            classification=payload.classification,
            classification_reason="manually added via admin API",
            human_edited=True,
            created_at=datetime.now(),
        )
        session.add(row)
        await session.commit()
        detail = _knowledge_detail(row)
    return detail


@router.put("/knowledge/{doc_id}", response_model=KnowledgeDocDetail)
async def update_knowledge_doc(
    doc_id: int,
    payload: KnowledgeUpdateRequest,
    sessions: SessionFactoryDep,
) -> KnowledgeDocDetail:
    """Edit a knowledge doc's content and/or classification. Sets
    human_edited=True so re-ingestion won't overwrite the manual edit."""
    async with sessions() as session:
        row = await session.get(ServiceKnowledgeDocRow, doc_id)
        if row is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND, f"doc {doc_id} not found",
            )
        if payload.content is not None:
            row.content = payload.content
            row.content_hash = hashlib.sha256(
                payload.content.encode("utf-8")
            ).hexdigest()
        if payload.classification is not None:
            row.classification = payload.classification
        row.human_edited = True
        await session.commit()
        detail = _knowledge_detail(row)
    return detail


@router.delete("/knowledge/{doc_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_knowledge_doc(
    doc_id: int, sessions: SessionFactoryDep,
) -> None:
    async with sessions() as session:
        row = await session.get(ServiceKnowledgeDocRow, doc_id)
        if row is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND, f"doc {doc_id} not found",
            )
        await session.delete(row)
        await session.commit()


# ── System profile (系统画像 / FEAT) — read + regenerate ──────────────
# Per-service system-level view. GET returns latest (or a specific sha);
# regenerate refreshes the DB aggregates + AI narrative for the latest
# profiled sha WITHOUT re-pulling source (same sha = same code = same
# framework facts, reused). Generated in-scan by the system_profile stage.


class SystemProfileResponse(BaseModel):
    service_name: str
    project: str
    sha: str
    framework: dict            # {languages, framework, version, deps, layers, ...}
    surface: dict              # attack-surface aggregate (references interface ids)
    flow: dict                 # tech-flow topology + AI key_flows
    risks: dict                # risk aggregate (references finding ids)
    recon: dict                # pentest recon: entry points / boundaries / injection
    narrative: str | None
    generator_version: str
    model: str | None
    input_tokens: int | None
    output_tokens: int | None
    generated_at: datetime


class SystemProfileHistoryItem(BaseModel):
    sha: str
    generator_version: str
    generated_at: datetime


class SystemProfileHistoryResponse(BaseModel):
    items: list[SystemProfileHistoryItem]


def _system_profile_response(
    row: ServiceSystemProfileRow,
) -> SystemProfileResponse:
    return SystemProfileResponse(
        service_name=row.service_name,
        project=row.project,
        sha=row.sha,
        framework=row.framework or {},
        surface=row.surface or {},
        flow=row.flow or {},
        risks=row.risks or {},
        recon=row.recon or {},
        narrative=row.narrative,
        generator_version=row.generator_version,
        model=row.model,
        input_tokens=row.input_tokens,
        output_tokens=row.output_tokens,
        generated_at=row.generated_at,
    )


@router.get(
    "/services/{service_name}/system-profile",
    response_model=SystemProfileResponse,
)
async def get_system_profile(
    service_name: str,
    sessions: SessionFactoryDep,
    sha: str | None = Query(default=None),
    project: str = Query(default="default"),
) -> SystemProfileResponse:
    """The service's system profile at `sha` (or the latest if omitted).
    404 when the service has no profile yet (never scanned / disabled)."""
    async with sessions() as session:
        stmt = select(ServiceSystemProfileRow).where(
            ServiceSystemProfileRow.service_name == service_name,
            ServiceSystemProfileRow.project == project,
        )
        if sha is not None:
            stmt = stmt.where(ServiceSystemProfileRow.sha == sha)
        stmt = stmt.order_by(ServiceSystemProfileRow.generated_at.desc())
        row = (await session.scalars(stmt)).first()
    if row is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            f"no system profile for service {service_name!r}",
        )
    return _system_profile_response(row)


@router.get(
    "/services/{service_name}/system-profile/history",
    response_model=SystemProfileHistoryResponse,
)
async def system_profile_history(
    service_name: str,
    sessions: SessionFactoryDep,
    project: str = Query(default="default"),
) -> SystemProfileHistoryResponse:
    """All profiled shas for a service, newest first (one row per sha)."""
    async with sessions() as session:
        rows = (await session.scalars(
            select(ServiceSystemProfileRow)
            .where(
                ServiceSystemProfileRow.service_name == service_name,
                ServiceSystemProfileRow.project == project,
            )
            .order_by(ServiceSystemProfileRow.generated_at.desc())
        )).all()
    return SystemProfileHistoryResponse(items=[
        SystemProfileHistoryItem(
            sha=r.sha,
            generator_version=r.generator_version,
            generated_at=r.generated_at,
        )
        for r in rows
    ])


@router.post(
    "/services/{service_name}/system-profile/regenerate",
    response_model=SystemProfileResponse,
)
async def regenerate_system_profile(
    service_name: str,
    sessions: SessionFactoryDep,
    project: str = Query(default="default"),
) -> SystemProfileResponse:
    """Refresh the latest profile's DB aggregates + AI narrative in place.

    Source-free: reuses the stored framework facts of the latest profiled sha
    (same sha = same code), so it needn't re-pull the repo. 404 if the service
    has never been profiled — run a scan first to seed one.
    """
    async with sessions() as session:
        latest = (await session.scalars(
            select(ServiceSystemProfileRow)
            .where(
                ServiceSystemProfileRow.service_name == service_name,
                ServiceSystemProfileRow.project == project,
            )
            .order_by(ServiceSystemProfileRow.generated_at.desc())
        )).first()
    if latest is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            f"no system profile to regenerate for service {service_name!r} "
            "— run a scan first",
        )

    from app.services.profiling import (
        SystemProfileBuilder,
        upsert_system_profile,
    )
    builder = SystemProfileBuilder()
    async with sessions() as session:
        result = await builder.rebuild(
            session, service_name=service_name, sha=latest.sha,
            project=project, framework=latest.framework or {},
        )
        await upsert_system_profile(
            session, service_name=service_name, sha=latest.sha,
            project=project, result=result,
        )
        await session.commit()
        row = (await session.scalars(
            select(ServiceSystemProfileRow).where(
                ServiceSystemProfileRow.service_name == service_name,
                ServiceSystemProfileRow.project == project,
                ServiceSystemProfileRow.sha == latest.sha,
            )
        )).first()
    return _system_profile_response(row)


@router.get("/projects/{key}/system-profile")
async def project_system_profile(
    key: str,
    sessions: SessionFactoryDep,
) -> dict:
    """项目级系统画像 rollup —— 一页看整个项目:技术栈汇总 / 服务清单 /
    跨服务调用拓扑 / 项目级暴露面·风险·渗透视角。实时聚合(不落表),缺画像的
    服务从 interfaces/findings 兜底,保证未画像服务也有基本统计。"""
    from app.services.profiling import build_project_rollup
    async with sessions() as session:
        return await build_project_rollup(session, project=key)


# ── AI rules + skills (read-only visibility — FEAT-020 phase B1) ──────


_rules_registry_box: list = []


def _get_rules_registry():
    """Lazily-built, process-cached RulesRegistry for read-only API queries.

    Reuses the same sources as the scanner (master_rules.json + ASVS). The
    scanner keeps its own registry; this one is just for the admin console's
    rules browser. Cleared by custom-rule writes once B2 lands."""
    if not _rules_registry_box:
        from app.services.rules import build_default_registry
        _rules_registry_box.append(build_default_registry())
    return _rules_registry_box[0]


class RuleItem(BaseModel):
    source: str                       # master_rules | asvs | custom
    rule_id: str
    title: str
    severity: str | None
    level: str | None
    cwes: list[str]
    owasp_refs: list[str]
    asvs_refs: list[str]
    languages: list[str]
    source_url: str | None


class RuleDetail(RuleItem):
    description: str
    license: str


class RuleListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[RuleItem]


def _rule_detail(r) -> RuleDetail:
    return RuleDetail(
        source=r.source,
        rule_id=r.rule_id,
        title=r.title,
        severity=r.severity,
        level=r.level,
        cwes=list(r.cwes),
        owasp_refs=list(r.owasp_refs),
        asvs_refs=list(r.asvs_refs),
        languages=list(r.languages),
        source_url=r.source_url,
        description=r.description,
        license=r.license,
    )


@router.get("/ai/rules", response_model=RuleListResponse)
async def list_rules(
    q: str | None = Query(default=None, description="substring over rule_id/title/description"),
    source: str | None = Query(default=None),
    cwe: str | None = Query(default=None, description="e.g. CWE-89"),
    owasp: str | None = Query(default=None, description="e.g. API01:2023"),
    asvs: str | None = Query(default=None, description="ASVS chapter/ref substring"),
    language: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> RuleListResponse:
    """Browse the reference-rule corpus the AI scan draws on (master_rules
    ~2038 + ASVS + any custom). Read-only. Filter by source/cwe/owasp/asvs/
    language and a free-text `q`; paginated."""
    reg = _get_rules_registry()
    rules = reg.all_rules()

    if source:
        rules = [r for r in rules if r.source == source]
    if cwe:
        cu = cwe.upper()
        rules = [r for r in rules if any(cu == c.upper() for c in r.cwes)]
    if owasp:
        rules = [r for r in rules if owasp in r.owasp_refs]
    if asvs:
        rules = [r for r in rules if any(asvs in a for a in r.asvs_refs)]
    if language:
        lang = language.lower()
        rules = [
            r for r in rules
            if not r.languages or lang in [x.lower() for x in r.languages]
        ]
    if q:
        ql = q.lower()
        rules = [
            r for r in rules
            if ql in r.rule_id.lower()
            or ql in (r.title or "").lower()
            or ql in (r.description or "").lower()
        ]

    total = len(rules)
    page = rules[offset:offset + limit]
    items = [
        RuleItem(**_rule_detail(r).model_dump(
            include=set(RuleItem.model_fields)
        ))
        for r in page
    ]
    return RuleListResponse(total=total, limit=limit, offset=offset, items=items)


@router.get("/ai/rules/{source}/{rule_id:path}", response_model=RuleDetail)
async def get_rule(source: str, rule_id: str) -> RuleDetail:
    """One rule's full text by (source, rule_id). rule_id may contain
    slashes (semgrep ids) — matched as a path segment."""
    reg = _get_rules_registry()
    for r in reg.all_rules():
        if r.source == source and r.rule_id == rule_id:
            return _rule_detail(r)
    raise HTTPException(
        status.HTTP_404_NOT_FOUND, f"rule {source}:{rule_id} not found",
    )


class SkillItem(BaseModel):
    skill_id: str
    name: str
    summary: str
    subdomain: str
    tags: list[str]
    mitre_attack: list[str]
    nist_csf: list[str]
    d3fend_techniques: list[str]
    atlas_techniques: list[str]


class SkillDetail(SkillItem):
    body: str


class SkillListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[SkillItem]


def _skill_detail(s) -> SkillDetail:
    return SkillDetail(
        skill_id=s.skill_id,
        name=s.name,
        summary=s.summary,
        subdomain=s.subdomain,
        tags=list(s.tags),
        mitre_attack=list(s.mitre_attack),
        nist_csf=list(s.nist_csf),
        d3fend_techniques=list(s.d3fend_techniques),
        atlas_techniques=list(s.atlas_techniques),
        body=s.body,
    )


def _all_skills() -> list:
    from app.services.engines.ai.skills import default_skill_loader
    return list(getattr(default_skill_loader(), "skills", []))


@router.get("/ai/skills", response_model=SkillListResponse)
async def list_skills(
    q: str | None = Query(default=None, description="substring over id/name/summary"),
    subdomain: str | None = Query(default=None),
    tag: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> SkillListResponse:
    """Browse the methodology skills (AgentSkills) the AI scan injects as
    per-category guidance. Read-only. Filter by subdomain/tag/`q`."""
    skills = _all_skills()
    if subdomain:
        skills = [s for s in skills if s.subdomain == subdomain]
    if tag:
        skills = [s for s in skills if tag in s.tags]
    if q:
        ql = q.lower()
        skills = [
            s for s in skills
            if ql in s.skill_id.lower()
            or ql in (s.name or "").lower()
            or ql in (s.summary or "").lower()
        ]
    skills.sort(key=lambda s: s.skill_id)
    total = len(skills)
    page = skills[offset:offset + limit]
    items = [
        SkillItem(**_skill_detail(s).model_dump(
            include=set(SkillItem.model_fields)
        ))
        for s in page
    ]
    return SkillListResponse(total=total, limit=limit, offset=offset, items=items)


@router.get("/ai/skills/{skill_id}", response_model=SkillDetail)
async def get_skill(skill_id: str) -> SkillDetail:
    for s in _all_skills():
        if s.skill_id == skill_id:
            return _skill_detail(s)
    raise HTTPException(
        status.HTTP_404_NOT_FOUND, f"skill {skill_id!r} not found",
    )


# ── AI custom rules (operator-authored, DB-backed — FEAT-021 phase B2) ─


class CustomRuleItem(BaseModel):
    rule_id: str
    enabled: bool
    title: str
    license: str
    cwes: list[str]
    owasp_refs: list[str]
    asvs_refs: list[str]
    languages: list[str]
    severity: str | None
    level: str | None
    source_url: str | None
    updated_at: datetime
    updated_by: str | None


class CustomRuleDetail(CustomRuleItem):
    description: str


class CustomRuleListResponse(BaseModel):
    total: int
    items: list[CustomRuleItem]


class CustomRuleCreateRequest(BaseModel):
    rule_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    license: str = ""
    enabled: bool = True
    cwes: list[str] = []
    owasp_refs: list[str] = []
    asvs_refs: list[str] = []
    languages: list[str] = []
    severity: str | None = None
    level: str | None = None
    source_url: str | None = None
    updated_by: str | None = None


class CustomRuleUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1)
    description: str | None = Field(default=None, min_length=1)
    license: str | None = None
    enabled: bool | None = None
    cwes: list[str] | None = None
    owasp_refs: list[str] | None = None
    asvs_refs: list[str] | None = None
    languages: list[str] | None = None
    severity: str | None = None
    level: str | None = None
    source_url: str | None = None
    updated_by: str | None = None


_CUSTOM_RULE_UPDATABLE = (
    "title", "description", "license", "enabled", "cwes", "owasp_refs",
    "asvs_refs", "languages", "severity", "level", "source_url",
)


def _custom_rule_detail(row: AiCustomRuleRow) -> CustomRuleDetail:
    return CustomRuleDetail(
        rule_id=row.rule_id,
        enabled=row.enabled,
        title=row.title,
        license=row.license or "",
        cwes=list(row.cwes or []),
        owasp_refs=list(row.owasp_refs or []),
        asvs_refs=list(row.asvs_refs or []),
        languages=list(row.languages or []),
        severity=row.severity,
        level=row.level,
        source_url=row.source_url,
        updated_at=row.updated_at,
        updated_by=row.updated_by,
        description=row.description,
    )


async def _after_custom_rule_write(session, request: Request) -> None:
    """Refresh the in-memory snapshot from DB, drop the admin read-registry
    cache, and invalidate the scanner so both re-read custom rules."""
    from app.services.rules import refresh_custom_rules
    await refresh_custom_rules(session)
    _rules_registry_box.clear()
    _invalidate_scanner(request)


@router.get("/ai/custom-rules", response_model=CustomRuleListResponse)
async def list_custom_rules(
    sessions: SessionFactoryDep,
    enabled: bool | None = Query(default=None),
) -> CustomRuleListResponse:
    """List operator-authored custom rules (incl. disabled). These merge
    into the shared rule corpus (`GET /ai/rules?source=custom`) and feed
    category prompts by their cwe/owasp/asvs mapping."""
    async with sessions() as session:
        stmt = select(AiCustomRuleRow)
        if enabled is not None:
            stmt = stmt.where(AiCustomRuleRow.enabled.is_(enabled))
        stmt = stmt.order_by(AiCustomRuleRow.rule_id)
        rows = (await session.scalars(stmt)).all()
    items = [
        CustomRuleItem(**_custom_rule_detail(r).model_dump(
            include=set(CustomRuleItem.model_fields)
        ))
        for r in rows
    ]
    return CustomRuleListResponse(total=len(items), items=items)


@router.get("/ai/custom-rules/{rule_id}", response_model=CustomRuleDetail)
async def get_custom_rule(
    rule_id: str, sessions: SessionFactoryDep,
) -> CustomRuleDetail:
    async with sessions() as session:
        row = (await session.scalars(
            select(AiCustomRuleRow).where(AiCustomRuleRow.rule_id == rule_id)
        )).first()
    if row is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, f"custom rule {rule_id!r} not found",
        )
    return _custom_rule_detail(row)


@router.post(
    "/ai/custom-rules", response_model=CustomRuleDetail,
    status_code=status.HTTP_201_CREATED,
)
async def create_custom_rule(
    payload: CustomRuleCreateRequest,
    sessions: SessionFactoryDep,
    request: Request,
) -> CustomRuleDetail:
    async with sessions() as session:
        dup = (await session.scalars(
            select(AiCustomRuleRow.id).where(
                AiCustomRuleRow.rule_id == payload.rule_id
            )
        )).first()
        if dup is not None:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"custom rule {payload.rule_id!r} already exists",
            )
        row = AiCustomRuleRow(
            rule_id=payload.rule_id,
            enabled=payload.enabled,
            title=payload.title,
            description=payload.description,
            license=payload.license,
            cwes=payload.cwes,
            owasp_refs=payload.owasp_refs,
            asvs_refs=payload.asvs_refs,
            languages=payload.languages,
            severity=payload.severity,
            level=payload.level,
            source_url=payload.source_url,
            updated_at=datetime.now(),
            updated_by=payload.updated_by,
        )
        session.add(row)
        await session.commit()
        detail = _custom_rule_detail(row)
        await _after_custom_rule_write(session, request)
    return detail


@router.put("/ai/custom-rules/{rule_id}", response_model=CustomRuleDetail)
async def update_custom_rule(
    rule_id: str,
    payload: CustomRuleUpdateRequest,
    sessions: SessionFactoryDep,
    request: Request,
) -> CustomRuleDetail:
    changes = payload.model_dump(exclude_unset=True)
    async with sessions() as session:
        row = (await session.scalars(
            select(AiCustomRuleRow).where(AiCustomRuleRow.rule_id == rule_id)
        )).first()
        if row is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND,
                f"custom rule {rule_id!r} not found",
            )
        for field in _CUSTOM_RULE_UPDATABLE:
            if field in changes:
                setattr(row, field, changes[field])
        row.updated_at = datetime.now()
        if "updated_by" in changes:
            row.updated_by = changes["updated_by"]
        await session.commit()
        detail = _custom_rule_detail(row)
        await _after_custom_rule_write(session, request)
    return detail


@router.delete(
    "/ai/custom-rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_custom_rule(
    rule_id: str, sessions: SessionFactoryDep, request: Request,
) -> None:
    async with sessions() as session:
        row = (await session.scalars(
            select(AiCustomRuleRow).where(AiCustomRuleRow.rule_id == rule_id)
        )).first()
        if row is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND,
                f"custom rule {rule_id!r} not found",
            )
        await session.delete(row)
        await session.commit()
        await _after_custom_rule_write(session, request)


# ── Project understanding: interface edit + service profile (FEAT-022 D) ─


class InterfaceProfileUpdateRequest(BaseModel):
    """Edit an interface's business profile. Any field set marks the
    interface human_locked (risk-classify then skips it) unless
    human_locked is given explicitly (e.g. to unlock)."""
    business_summary: str | None = None
    sensitivity: str | None = None
    op_type: str | None = None
    risk_level: str | None = None
    description: str | None = None
    human_locked: bool | None = None
    updated_by: str | None = None


class InterfaceProfileResponse(BaseModel):
    id: int
    service_name: str
    http_method: str
    path: str
    handler: str | None
    description: str | None
    business_summary: str | None
    sensitivity: str | None
    op_type: str | None
    risk_level: str | None
    human_locked: bool


_IFACE_PROFILE_FIELDS = (
    "business_summary", "sensitivity", "op_type", "risk_level", "description",
)


@router.put("/interfaces/{interface_id}", response_model=InterfaceProfileResponse)
async def update_interface_profile(
    interface_id: int,
    payload: InterfaceProfileUpdateRequest,
    sessions: SessionFactoryDep,
) -> InterfaceProfileResponse:
    """Edit an interface's business profile (risk_level / sensitivity /
    op_type / business_summary / description). Editing locks the row
    (human_locked=true) so the AI risk-classify phase won't overwrite it;
    pass human_locked=false to hand it back to the classifier. Applies on
    the next scan (risk-classify reads the row)."""
    changes = payload.model_dump(exclude_unset=True)
    async with sessions() as session:
        row = await session.get(ServiceInterfaceRow, interface_id)
        if row is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND,
                f"interface {interface_id} not found",
            )
        touched_profile = False
        for field in _IFACE_PROFILE_FIELDS:
            if field in changes:
                setattr(row, field, changes[field])
                touched_profile = True
        if "human_locked" in changes:
            row.human_locked = changes["human_locked"]
        elif touched_profile:
            row.human_locked = True
        await session.commit()
        resp = InterfaceProfileResponse(
            id=row.id, service_name=row.service_name,
            http_method=row.http_method, path=row.path, handler=row.handler,
            description=row.description, business_summary=row.business_summary,
            sensitivity=row.sensitivity, op_type=row.op_type,
            risk_level=row.risk_level, human_locked=row.human_locked,
        )
    return resp


class ServiceProfileBody(BaseModel):
    business_summary: str | None = None
    description: str | None = None
    updated_by: str | None = None


class ServiceProfileResponse(BaseModel):
    service_name: str
    business_summary: str | None
    description: str | None
    updated_at: datetime | None
    updated_by: str | None


@router.get(
    "/services/{service_name}/profile", response_model=ServiceProfileResponse,
)
async def get_service_profile(
    service_name: str, sessions: SessionFactoryDep,
) -> ServiceProfileResponse:
    """Operator-authored service-level business context. Returns an empty
    profile (null fields) when none has been set yet."""
    async with sessions() as session:
        row = (await session.scalars(
            select(ServiceProfileRow).where(
                ServiceProfileRow.service_name == service_name
            )
        )).first()
    if row is None:
        return ServiceProfileResponse(
            service_name=service_name, business_summary=None,
            description=None, updated_at=None, updated_by=None,
        )
    return ServiceProfileResponse(
        service_name=row.service_name,
        business_summary=row.business_summary,
        description=row.description,
        updated_at=row.updated_at,
        updated_by=row.updated_by,
    )


@router.put(
    "/services/{service_name}/profile", response_model=ServiceProfileResponse,
)
async def upsert_service_profile(
    service_name: str,
    payload: ServiceProfileBody,
    sessions: SessionFactoryDep,
) -> ServiceProfileResponse:
    """Create or update a service's operator-authored profile. Folded into
    the AI scan context (build_ai_context) on the next scan."""
    async with sessions() as session:
        row = (await session.scalars(
            select(ServiceProfileRow).where(
                ServiceProfileRow.service_name == service_name
            )
        )).first()
        if row is None:
            row = ServiceProfileRow(
                service_name=service_name, updated_at=datetime.now(),
            )
            session.add(row)
        row.business_summary = payload.business_summary
        row.description = payload.description
        row.updated_at = datetime.now()
        row.updated_by = payload.updated_by
        await session.commit()
        resp = ServiceProfileResponse(
            service_name=row.service_name,
            business_summary=row.business_summary,
            description=row.description,
            updated_at=row.updated_at,
            updated_by=row.updated_by,
        )
    return resp


@router.delete(
    "/services/{service_name}/profile",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_service_profile(
    service_name: str, sessions: SessionFactoryDep,
) -> None:
    async with sessions() as session:
        row = (await session.scalars(
            select(ServiceProfileRow).where(
                ServiceProfileRow.service_name == service_name
            )
        )).first()
        if row is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND,
                f"no profile for service {service_name!r}",
            )
        await session.delete(row)
        await session.commit()


class AiContextPreviewResponse(BaseModel):
    service_name: str
    sha: str | None
    context: str


@router.get(
    "/services/{service_name}/ai-context",
    response_model=AiContextPreviewResponse,
)
async def preview_ai_context(
    service_name: str,
    sessions: SessionFactoryDep,
    sha: str | None = Query(default=None),
    project: str = Query(default="default"),
) -> AiContextPreviewResponse:
    """Preview the exact business-context blob the AI scan assembles for a
    service (profile + knowledge docs + interfaces + outbound calls). Read-
    only — lets the console show 'what the AI sees'."""
    from app.services.knowledge import build_ai_context
    async with sessions() as session:
        ctx = await build_ai_context(
            session, service_name=service_name, sha=sha, project=project,
        )
    return AiContextPreviewResponse(
        service_name=service_name, sha=sha, context=ctx,
    )


# ── Multi-project: projects + services CRUD (FEAT-024 M1) ─────────────


async def _reload_manifest(request: Request) -> None:
    """Rebuild app.state.manifest from the DB after a project/service change.
    No-op for injected-manifest (test) apps."""
    reload = getattr(request.app.state, "reload_manifest", None)
    if callable(reload):
        await reload()


class ProjectItem(BaseModel):
    key: str
    name: str
    enabled: bool
    service_count: int
    created_at: datetime
    created_by: str | None


class ProjectListResponse(BaseModel):
    total: int
    items: list[ProjectItem]


class ProjectCreateRequest(BaseModel):
    key: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1)
    enabled: bool = True
    created_by: str | None = None


class ProjectUpdateRequest(BaseModel):
    name: str | None = None
    enabled: bool | None = None


class ServiceItem(BaseModel):
    project: str
    group_name: str
    name: str
    repo_url: str
    ref: str
    path_in_repo: str
    language: object
    framework: str | None
    service_type: str
    internal_url: str | None
    dast_target_url: str | None
    enabled: bool


class ServiceListResponse(BaseModel):
    total: int
    items: list[ServiceItem]


class ServiceCreateRequest(BaseModel):
    name: str = Field(min_length=1)
    repo_url: str = Field(min_length=1)
    group_name: str = "default"
    ref: str = "main"
    path_in_repo: str = "."
    language: object = "unknown"
    framework: str | None = None
    service_type: str = "service"
    internal_url: str | None = None
    dast_target_url: str | None = None
    enabled: bool = True


class ServiceUpdateRequest(BaseModel):
    group_name: str | None = None
    repo_url: str | None = None
    ref: str | None = None
    path_in_repo: str | None = None
    language: object | None = None
    framework: str | None = None
    service_type: str | None = None
    internal_url: str | None = None
    dast_target_url: str | None = None
    enabled: bool | None = None


_SERVICE_UPDATABLE = (
    "group_name", "repo_url", "ref", "path_in_repo", "language",
    "framework", "service_type", "internal_url", "dast_target_url", "enabled",
)


def _service_item(r: ServiceRecordRow) -> ServiceItem:
    return ServiceItem(
        project=r.project, group_name=r.group_name, name=r.name,
        repo_url=r.repo_url, ref=r.ref, path_in_repo=r.path_in_repo,
        language=r.language, framework=r.framework,
        service_type=r.service_type, internal_url=r.internal_url,
        dast_target_url=r.dast_target_url,
        enabled=r.enabled,
    )


@router.get("/projects", response_model=ProjectListResponse)
async def list_projects(sessions: SessionFactoryDep) -> ProjectListResponse:
    """List projects with their service counts."""
    async with sessions() as session:
        rows = (await session.scalars(
            select(ProjectRow).order_by(ProjectRow.key)
        )).all()
        counts = dict((await session.execute(
            select(ServiceRecordRow.project, func.count(ServiceRecordRow.id))
            .group_by(ServiceRecordRow.project)
        )).all())
    items = [
        ProjectItem(
            key=p.key, name=p.name, enabled=p.enabled,
            service_count=int(counts.get(p.key, 0)),
            created_at=p.created_at, created_by=p.created_by,
        )
        for p in rows
    ]
    return ProjectListResponse(total=len(items), items=items)


@router.post(
    "/projects", response_model=ProjectItem,
    status_code=status.HTTP_201_CREATED,
)
async def create_project(
    payload: ProjectCreateRequest,
    sessions: SessionFactoryDep,
    request: Request,
) -> ProjectItem:
    async with sessions() as session:
        dup = (await session.scalars(
            select(ProjectRow.id).where(ProjectRow.key == payload.key)
        )).first()
        if dup is not None:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"project {payload.key!r} already exists",
            )
        row = ProjectRow(
            key=payload.key, name=payload.name, enabled=payload.enabled,
            created_at=datetime.now(), created_by=payload.created_by,
        )
        session.add(row)
        await session.commit()
        item = ProjectItem(
            key=row.key, name=row.name, enabled=row.enabled,
            service_count=0, created_at=row.created_at,
            created_by=row.created_by,
        )
    await _reload_manifest(request)
    return item


@router.put("/projects/{key}", response_model=ProjectItem)
async def update_project(
    key: str,
    payload: ProjectUpdateRequest,
    sessions: SessionFactoryDep,
    request: Request,
) -> ProjectItem:
    changes = payload.model_dump(exclude_unset=True)
    async with sessions() as session:
        row = (await session.scalars(
            select(ProjectRow).where(ProjectRow.key == key)
        )).first()
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"project {key!r} not found")
        if "name" in changes:
            row.name = changes["name"]
        if "enabled" in changes:
            row.enabled = changes["enabled"]
        await session.commit()
        n = await session.scalar(
            select(func.count(ServiceRecordRow.id)).where(
                ServiceRecordRow.project == key
            )
        )
        item = ProjectItem(
            key=row.key, name=row.name, enabled=row.enabled,
            service_count=int(n or 0), created_at=row.created_at,
            created_by=row.created_by,
        )
    await _reload_manifest(request)
    return item


@router.delete("/projects/{key}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project(
    key: str, sessions: SessionFactoryDep, request: Request,
) -> None:
    """Delete a project and its service definitions. The `default` project
    (home of legacy single-project data) can't be deleted."""
    if key == "default":
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "the 'default' project can't be deleted",
        )
    async with sessions() as session:
        row = (await session.scalars(
            select(ProjectRow).where(ProjectRow.key == key)
        )).first()
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"project {key!r} not found")
        for svc in (await session.scalars(
            select(ServiceRecordRow).where(ServiceRecordRow.project == key)
        )).all():
            await session.delete(svc)
        for cfg in (await session.scalars(
            select(ProjectConfigRow).where(ProjectConfigRow.project == key)
        )).all():
            await session.delete(cfg)
        await session.delete(row)
        await session.commit()
    await _reload_manifest(request)


@router.get("/projects/{key}/services", response_model=ServiceListResponse)
async def list_project_services(
    key: str, sessions: SessionFactoryDep,
) -> ServiceListResponse:
    async with sessions() as session:
        rows = (await session.scalars(
            select(ServiceRecordRow)
            .where(ServiceRecordRow.project == key)
            .order_by(ServiceRecordRow.name)
        )).all()
    return ServiceListResponse(
        total=len(rows), items=[_service_item(r) for r in rows],
    )


@router.post(
    "/projects/{key}/services", response_model=ServiceItem,
    status_code=status.HTTP_201_CREATED,
)
async def create_project_service(
    key: str,
    payload: ServiceCreateRequest,
    sessions: SessionFactoryDep,
    request: Request,
) -> ServiceItem:
    async with sessions() as session:
        proj = (await session.scalars(
            select(ProjectRow.id).where(ProjectRow.key == key)
        )).first()
        if proj is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"project {key!r} not found")
        dup = (await session.scalars(
            select(ServiceRecordRow.id).where(
                ServiceRecordRow.project == key,
                ServiceRecordRow.name == payload.name,
            )
        )).first()
        if dup is not None:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"service {payload.name!r} already exists in project {key!r}",
            )
        # ADR-0019: a repo_url belongs to exactly one project (webhook routes
        # by repo_url → must be unambiguous). Reject cross-project reuse.
        cross = (await session.scalars(
            select(ServiceRecordRow.project).where(
                ServiceRecordRow.repo_url == payload.repo_url,
                ServiceRecordRow.project != key,
            )
        )).first()
        if cross is not None:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"repo {payload.repo_url!r} already belongs to project "
                f"{cross!r}; a repo can't span projects (ADR-0019)",
            )
        now = datetime.now()
        row = ServiceRecordRow(
            project=key, group_name=payload.group_name, name=payload.name,
            repo_url=payload.repo_url, ref=payload.ref,
            path_in_repo=payload.path_in_repo, language=payload.language,
            framework=payload.framework, service_type=payload.service_type,
            internal_url=payload.internal_url,
            dast_target_url=payload.dast_target_url, enabled=payload.enabled,
            created_at=now, updated_at=now,
        )
        session.add(row)
        await session.commit()
        item = _service_item(row)
    await _reload_manifest(request)
    return item


@router.put(
    "/projects/{key}/services/{name}", response_model=ServiceItem,
)
async def update_project_service(
    key: str,
    name: str,
    payload: ServiceUpdateRequest,
    sessions: SessionFactoryDep,
    request: Request,
) -> ServiceItem:
    changes = payload.model_dump(exclude_unset=True)
    async with sessions() as session:
        row = (await session.scalars(
            select(ServiceRecordRow).where(
                ServiceRecordRow.project == key,
                ServiceRecordRow.name == name,
            )
        )).first()
        if row is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND,
                f"service {name!r} not found in project {key!r}",
            )
        # ADR-0019: keep repo_url single-project on repo change.
        if "repo_url" in changes:
            cross = (await session.scalars(
                select(ServiceRecordRow.project).where(
                    ServiceRecordRow.repo_url == changes["repo_url"],
                    ServiceRecordRow.project != key,
                )
            )).first()
            if cross is not None:
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    f"repo {changes['repo_url']!r} already belongs to "
                    f"project {cross!r} (ADR-0019)",
                )
        for field in _SERVICE_UPDATABLE:
            if field in changes:
                setattr(row, field, changes[field])
        row.updated_at = datetime.now()
        await session.commit()
        item = _service_item(row)
    await _reload_manifest(request)
    return item


@router.delete(
    "/projects/{key}/services/{name}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_project_service(
    key: str, name: str, sessions: SessionFactoryDep, request: Request,
) -> None:
    async with sessions() as session:
        row = (await session.scalars(
            select(ServiceRecordRow).where(
                ServiceRecordRow.project == key,
                ServiceRecordRow.name == name,
            )
        )).first()
        if row is None:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND,
                f"service {name!r} not found in project {key!r}",
            )
        await session.delete(row)
        await session.commit()
    await _reload_manifest(request)


# ── Multi-project: per-project scan-config overrides (FEAT-027 M3) ────────


class ProjectConfigItem(BaseModel):
    key: str
    global_default: object | None   # value on the global settings singleton
    value: object | None            # effective for this project (override or global)
    is_overridden: bool             # a row exists in project_config for this project


class ProjectConfigListResponse(BaseModel):
    items: list[ProjectConfigItem]


class ProjectConfigUpdateRequest(BaseModel):
    updates: dict[str, object]
    updated_by: str | None = None


async def _require_project(session, key: str) -> None:
    exists = await session.scalar(
        select(func.count(ProjectRow.id)).where(ProjectRow.key == key)
    )
    if not exists:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, f"project {key!r} not found"
        )


@router.get(
    "/projects/{key}/config", response_model=ProjectConfigListResponse,
)
async def get_project_config(
    key: str, sessions: SessionFactoryDep,
) -> ProjectConfigListResponse:
    """The per-project-overridable scan-config keys with global default,
    this project's effective value, and whether it overrode each.

    Only verify toggle / verify severities / AI concurrency are per-project;
    categories, rules, skills, models stay global (see project_config_store).
    """
    async with sessions() as session:
        await _require_project(session, key)
        items = await project_config_store.describe(session, key)
    return ProjectConfigListResponse(
        items=[ProjectConfigItem(**it) for it in items]
    )


@router.put(
    "/projects/{key}/config", response_model=ProjectConfigListResponse,
)
async def update_project_config(
    key: str,
    body: ProjectConfigUpdateRequest,
    sessions: SessionFactoryDep,
) -> ProjectConfigListResponse:
    """Set per-project overrides (all-or-nothing). No scanner rebuild needed —
    the AI engine resolves these per scan for the target project."""
    if not body.updates:
        raise HTTPException(status_code=400, detail="no updates provided")
    try:
        async with sessions() as session:
            await _require_project(session, key)
            await project_config_store.set_overrides(
                session, key, body.updates, updated_by=body.updated_by,
            )
            await session.commit()
        async with sessions() as session:
            items = await project_config_store.describe(session, key)
    except project_config_store.ConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ProjectConfigListResponse(
        items=[ProjectConfigItem(**it) for it in items]
    )


@router.delete(
    "/projects/{key}/config/{config_key}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_project_config(
    key: str, config_key: str, sessions: SessionFactoryDep,
) -> None:
    """Drop one per-project override so it falls back to the global value.
    404 if the project or the override doesn't exist."""
    try:
        async with sessions() as session:
            await _require_project(session, key)
            existed = await project_config_store.delete_override(
                session, key, config_key,
            )
            await session.commit()
    except project_config_store.ConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not existed:
        raise HTTPException(
            status_code=404,
            detail=f"no override for {config_key!r} in project {key!r}",
        )


# ── Group import (FEAT-030) ─────────────────────────────────────────
# Register a whole project from a GitLab group path: discover repos →
# preview → import as services (+ auto webhook) → re-sync later. See
# docs/features/group-import.md. Honors ADR-0019 (one repo → one project).

_WebhookLiteral = Literal["created", "exists", "failed", "skipped"]


class DiscoverGroupRequest(BaseModel):
    group_path: str = Field(min_length=1)      # e.g. "iam/middleground"
    project_key: str | None = None             # target project (may not exist yet)


class DiscoveredRepoItem(BaseModel):
    project_id: int
    path: str
    name: str
    repo_url: str
    suggested_name: str
    suggested_group_name: str
    suggested_ref: str
    suggested_language: str | None
    suggested_framework: str | None = None
    suggested_service_type: str = "service"
    status: Literal[
        "new", "already-in-this-project", "conflict-other-project",
        "archived", "empty",
    ]
    archived: bool
    empty: bool
    conflict_project: str | None = None
    selectable: bool


class DiscoverGroupResponse(BaseModel):
    group_path: str
    total: int
    items: list[DiscoveredRepoItem]


class ImportRepoSelection(BaseModel):
    project_id: int
    repo_url: str = Field(min_length=1)
    name: str = Field(min_length=1)
    group_name: str = "default"
    ref: str = "main"
    language: object = "unknown"
    framework: str | None = None
    service_type: str = "service"
    enabled: bool = True


class ImportGroupRequest(BaseModel):
    project_key: str = Field(min_length=1, max_length=64)
    project_name: str | None = None
    created_by: str | None = None
    group_path: str = Field(min_length=1)
    repos: list[ImportRepoSelection]


class ImportRepoResult(BaseModel):
    repo_url: str
    name: str
    outcome: Literal[
        "created", "skipped-conflict", "skipped-duplicate-name", "error",
    ]
    webhook: _WebhookLiteral
    detail: str | None = None


class ImportGroupResponse(BaseModel):
    project: ProjectItem
    created: int
    skipped: int
    items: list[ImportRepoResult]


class SyncGroupRequest(BaseModel):
    group_path: str = Field(min_length=1)


class SyncRepoResult(BaseModel):
    repo_url: str
    name: str
    status: Literal[
        "new", "already-registered", "conflict-other-project",
        "supplemented", "error",
    ]
    webhook: _WebhookLiteral
    detail: str | None = None


class SyncGroupResponse(BaseModel):
    project_key: str
    added: int
    skipped: int
    conflicts: int
    items: list[SyncRepoResult]


# ── group import helpers ────────────────────────────────────────────


def _webhook_target_url() -> str | None:
    """Full inbound-webhook URL GitLab should POST to, or None if the
    scanner's public base URL isn't configured (→ skip hook creation)."""
    base = settings.SCANNER_PUBLIC_URL
    if not base:
        return None
    return f"{base.rstrip('/')}{settings.API_PREFIX}/webhook"


def _suggested_service_name(path_with_namespace: str, group_path: str) -> str:
    """iam/middleground/team/auth (group iam/middleground) → team-auth.

    Flattening the sub-path keeps names unique across subgroups that reuse
    a leaf name (two 'auth' repos would collide on uq_service_project_name).
    """
    p = path_with_namespace
    prefix = group_path.strip("/") + "/"
    if p.startswith(prefix):
        p = p[len(prefix):]
    flat = p.strip("/").replace("/", "-")
    return flat or path_with_namespace.rsplit("/", 1)[-1]


def _uniquify(name: str, used: set[str]) -> str:
    if name not in used:
        return name
    i = 2
    while f"{name}-{i}" in used:
        i += 1
    return f"{name}-{i}"


async def _repo_owners(
    sessions: async_sessionmaker[AsyncSession], repo_urls: list[str],
) -> dict[str, str]:
    """repo_url → owning project key, for status classification."""
    if not repo_urls:
        return {}
    async with sessions() as session:
        rows = (await session.execute(
            select(ServiceRecordRow.repo_url, ServiceRecordRow.project)
            .where(ServiceRecordRow.repo_url.in_(repo_urls))
        )).all()
    return {ru: pj for ru, pj in rows}


async def _insert_service_row(
    sessions: async_sessionmaker[AsyncSession],
    project_key: str,
    sel: ImportRepoSelection,
) -> tuple[str, str | None]:
    """Insert one service, mirroring create_project_service's guards.

    Returns (outcome, detail). Commits per-row so a later repo's ADR-0019
    check sees earlier inserts and one failure never rolls back successes.
    """
    async with sessions() as session:
        dup = (await session.scalars(
            select(ServiceRecordRow.id).where(
                ServiceRecordRow.project == project_key,
                ServiceRecordRow.name == sel.name,
            )
        )).first()
        if dup is not None:
            return "skipped-duplicate-name", (
                f"service {sel.name!r} already exists in project {project_key!r}"
            )
        # ADR-0019: a repo_url belongs to exactly one project.
        cross = (await session.scalars(
            select(ServiceRecordRow.project).where(
                ServiceRecordRow.repo_url == sel.repo_url,
                ServiceRecordRow.project != project_key,
            )
        )).first()
        if cross is not None:
            return "skipped-conflict", (
                f"repo {sel.repo_url!r} already belongs to project {cross!r}"
            )
        now = datetime.now()
        session.add(ServiceRecordRow(
            project=project_key, group_name=sel.group_name, name=sel.name,
            repo_url=sel.repo_url, ref=sel.ref, path_in_repo=".",
            language=sel.language, framework=sel.framework,
            service_type=sel.service_type, internal_url=None,
            enabled=sel.enabled, created_at=now, updated_at=now,
        ))
        try:
            await session.commit()
        except IntegrityError as exc:
            await session.rollback()
            return "error", str(exc)
    return "created", None


async def _create_hook(
    gitlab: GitLabGroupClient, project_id: int, hook_url: str | None,
) -> tuple[_WebhookLiteral, str | None]:
    if not hook_url:
        return "skipped", "SCANNER_PUBLIC_URL not configured"
    res = await gitlab.ensure_push_mr_webhook(
        project_id, hook_url=hook_url, secret_token=settings.WEBHOOK_SECRET,
    )
    return res.outcome, res.detail


def _discover_status(
    repo: DiscoveredRepo, owner: str | None, project_key: str | None,
) -> tuple[str, bool, str | None]:
    """(status, selectable, conflict_project) — precedence:
    conflict > already-in-project > empty > archived > new."""
    if owner is not None and owner != project_key:
        return "conflict-other-project", False, owner
    if owner is not None:
        return "already-in-this-project", False, None
    if repo.empty:
        return "empty", True, None
    if repo.archived:
        return "archived", True, None
    return "new", True, None


# ── group import endpoints ──────────────────────────────────────────


@router.post("/projects/discover-group", response_model=DiscoverGroupResponse)
async def discover_group(
    payload: DiscoverGroupRequest,
    sessions: SessionFactoryDep,
    gitlab: GroupClientDep,
) -> DiscoverGroupResponse:
    """Enumerate all repos under a GitLab group path (read-only preview).

    No DB writes — the console shows this so the operator can select which
    repos to import. Each repo carries suggested defaults + a status telling
    whether it's new / already registered / conflicting with another project.
    """
    try:
        repos = await gitlab.list_group_projects(payload.group_path)
    except GitLabAuthError as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    except GroupNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc

    owners = await _repo_owners(sessions, [r.repo_url for r in repos])

    sem = asyncio.Semaphore(8)

    async def _lang(r: DiscoveredRepo) -> str | None:
        async with sem:
            return await gitlab.fetch_primary_language(r.project_id)

    langs = await asyncio.gather(*[_lang(r) for r in repos]) if repos else []

    used: set[str] = set()
    items: list[DiscoveredRepoItem] = []
    for repo, lang in zip(repos, langs):
        name = _uniquify(
            _suggested_service_name(repo.path_with_namespace, payload.group_path),
            used,
        )
        used.add(name)
        owner = owners.get(repo.repo_url)
        status_v, selectable, conflict = _discover_status(
            repo, owner, payload.project_key,
        )
        items.append(DiscoveredRepoItem(
            project_id=repo.project_id,
            path=repo.path_with_namespace,
            name=repo.name,
            repo_url=repo.repo_url,
            suggested_name=name,
            suggested_group_name=payload.project_key or "default",
            suggested_ref=repo.default_branch or "main",
            suggested_language=lang,
            status=status_v,
            archived=repo.archived,
            empty=repo.empty,
            conflict_project=conflict,
            selectable=selectable,
        ))
    return DiscoverGroupResponse(
        group_path=payload.group_path, total=len(items), items=items,
    )


async def _project_item(
    sessions: async_sessionmaker[AsyncSession], key: str,
) -> ProjectItem:
    async with sessions() as session:
        proj = (await session.scalars(
            select(ProjectRow).where(ProjectRow.key == key)
        )).first()
        n = await session.scalar(
            select(func.count(ServiceRecordRow.id)).where(
                ServiceRecordRow.project == key
            )
        )
    return ProjectItem(
        key=proj.key, name=proj.name, enabled=proj.enabled,
        service_count=int(n or 0), created_at=proj.created_at,
        created_by=proj.created_by,
    )


@router.post("/projects/import-group", response_model=ImportGroupResponse)
async def import_group(
    payload: ImportGroupRequest,
    sessions: SessionFactoryDep,
    request: Request,
    gitlab: GroupClientDep,
) -> ImportGroupResponse:
    """Create the project (idempotent) + register the selected repos as
    services, and create a GitLab webhook for each. Conflicts/duplicates are
    skipped and reported per repo; webhook failures never abort the import."""
    async with sessions() as session:
        await ensure_project(session, payload.project_key, payload.project_name)
        await session.commit()

    hook_url = _webhook_target_url()
    results: list[ImportRepoResult] = []
    created = 0
    for sel in payload.repos:
        outcome, detail = await _insert_service_row(
            sessions, payload.project_key, sel,
        )
        webhook: _WebhookLiteral = "skipped"
        if outcome == "created":
            created += 1
            webhook, wdetail = await _create_hook(gitlab, sel.project_id, hook_url)
            detail = detail or wdetail
        results.append(ImportRepoResult(
            repo_url=sel.repo_url, name=sel.name, outcome=outcome,
            webhook=webhook, detail=detail,
        ))

    await _reload_manifest(request)
    item = await _project_item(sessions, payload.project_key)
    return ImportGroupResponse(
        project=item, created=created,
        skipped=len(results) - created, items=results,
    )


@router.post("/projects/{key}/sync-group", response_model=SyncGroupResponse)
async def sync_group(
    key: str,
    payload: SyncGroupRequest,
    sessions: SessionFactoryDep,
    request: Request,
    gitlab: GroupClientDep,
) -> SyncGroupResponse:
    """Re-scan a group for an existing project: add only newly-appeared repos
    and (idempotently) ensure each registered repo has its webhook. Reports
    which repos are new / already-registered / supplemented / conflicting."""
    async with sessions() as session:
        exists = (await session.scalars(
            select(ProjectRow.id).where(ProjectRow.key == key)
        )).first()
    if exists is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"project {key!r} not found")

    try:
        repos = await gitlab.list_group_projects(payload.group_path)
    except GitLabAuthError as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    except GroupNotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc

    owners = await _repo_owners(sessions, [r.repo_url for r in repos])
    hook_url = _webhook_target_url()
    used: set[str] = set()
    items: list[SyncRepoResult] = []
    added = conflicts = 0

    for repo in repos:
        owner = owners.get(repo.repo_url)
        if owner is not None and owner != key:
            conflicts += 1
            items.append(SyncRepoResult(
                repo_url=repo.repo_url, name=repo.name,
                status="conflict-other-project", webhook="skipped",
                detail=f"belongs to project {owner!r}",
            ))
            continue
        if owner == key:
            webhook, detail = await _create_hook(gitlab, repo.project_id, hook_url)
            items.append(SyncRepoResult(
                repo_url=repo.repo_url, name=repo.name,
                status="supplemented" if webhook == "created" else "already-registered",
                webhook=webhook, detail=detail,
            ))
            continue
        # New repo → insert with defaults.
        name = _uniquify(
            _suggested_service_name(repo.path_with_namespace, payload.group_path),
            used,
        )
        used.add(name)
        sel = ImportRepoSelection(
            project_id=repo.project_id, repo_url=repo.repo_url, name=name,
            group_name=key, ref=repo.default_branch or "main",
            language=await gitlab.fetch_primary_language(repo.project_id) or "unknown",
        )
        outcome, detail = await _insert_service_row(sessions, key, sel)
        if outcome == "created":
            added += 1
            webhook, wdetail = await _create_hook(gitlab, repo.project_id, hook_url)
            items.append(SyncRepoResult(
                repo_url=repo.repo_url, name=name, status="new",
                webhook=webhook, detail=detail or wdetail,
            ))
        else:
            items.append(SyncRepoResult(
                repo_url=repo.repo_url, name=name, status="error",
                webhook="skipped", detail=detail,
            ))

    await _reload_manifest(request)
    skipped = len(items) - added
    return SyncGroupResponse(
        project_key=key, added=added, skipped=skipped,
        conflicts=conflicts, items=items,
    )
