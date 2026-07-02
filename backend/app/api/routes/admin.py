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

import logging
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import Integer, func, select

from app.api.deps import (
    CoordinatorDep,
    ManifestDep,
    SessionFactoryDep,
    require_admin_token,
)
from app.db.models import (
    FindingInterfaceLinkRow,
    FindingRow,
    FindingVerdictRow,
    ScanRunRow,
    ServiceInterfaceRow,
)
from app.models import ChangeEvent, ServiceChange
from app.services.source import resolve_project
from app.services.findings.writer import (
    CloseReasonLiteral,
    close_finding,
    reopen_finding,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin", dependencies=[Depends(require_admin_token)])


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


class TriggerScanRequest(BaseModel):
    service: str
    ref: str = "main"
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
    severity: str | None = Query(default=None,
        description="CRITICAL | HIGH | MEDIUM | LOW"),
    status_filter: str | None = Query(default=None, alias="status",
        description="open | closed"),
    engine: str | None = Query(default=None),
    rule_prefix: str | None = Query(default=None,
        description="Match findings whose rule_id startswith this string"),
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
) -> list[ServiceSummary]:
    """List services declared in the manifest, each with current open/
    closed finding counts and the last scan timestamp."""
    out: list[ServiceSummary] = []
    async with sessions() as session:
        for group in manifest.groups:
            for svc in group.services:
                open_n = (await session.execute(
                    select(func.count(FindingRow.id))
                    .where(
                        FindingRow.service_name == svc.name,
                        FindingRow.status == "open",
                    )
                )).scalar_one()
                closed_n = (await session.execute(
                    select(func.count(FindingRow.id))
                    .where(
                        FindingRow.service_name == svc.name,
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
        )
        for r in rows
    ]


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
    resolved_id, head_sha = await resolve_project(svc.repo_url, payload.ref)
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
        ref=payload.ref,
        before_sha=None,
        after_sha=sha,
        changed_files=[],
        actor="admin",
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


# ── Stats ────────────────────────────────────────────────────────────


@router.get("/stats", response_model=StatsResponse)
async def stats(
    manifest: ManifestDep,
    sessions: SessionFactoryDep,
) -> StatsResponse:
    """Dashboard totals — finding counts grouped by severity, engine,
    and status; plus services count and last-scan timestamp."""
    async with sessions() as session:
        total = (await session.execute(
            select(func.count(FindingRow.id))
        )).scalar_one()

        by_severity_rows = (await session.execute(
            select(FindingRow.severity, func.count(FindingRow.id))
            .group_by(FindingRow.severity)
        )).all()
        by_engine_rows = (await session.execute(
            select(FindingRow.engine, func.count(FindingRow.id))
            .group_by(FindingRow.engine)
        )).all()
        by_status_rows = (await session.execute(
            select(FindingRow.status, func.count(FindingRow.id))
            .group_by(FindingRow.status)
        )).all()
        last_scan = (await session.scalars(
            select(ScanRunRow.started_at)
            .order_by(ScanRunRow.started_at.desc())
            .limit(1)
        )).first()

    services_count = sum(len(g.services) for g in manifest.groups)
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
        # Pull only the relevant rows; aggregation in Python keeps SQL
        # portable (SQLite has no date_trunc, PG does — easier this way).
        new_rows = (await session.scalars(
            select(FindingRow.first_seen_at)
            .where(FindingRow.first_seen_at >= datetime.combine(
                start, datetime.min.time()))
        )).all()
        closed_rows = (await session.scalars(
            select(FindingRow.closed_at)
            .where(FindingRow.closed_at >= datetime.combine(
                start, datetime.min.time()))
        )).all()
        # Open count at start of window — everything first_seen <= window start AND
        # (still open OR closed > window start).
        # Approximation: total findings first_seen before window − closed before window.
        before_total = (await session.execute(
            select(func.count(FindingRow.id))
            .where(FindingRow.first_seen_at < datetime.combine(
                start, datetime.min.time()))
        )).scalar_one()
        before_closed = (await session.execute(
            select(func.count(FindingRow.id))
            .where(
                FindingRow.closed_at.is_not(None),
                FindingRow.closed_at < datetime.combine(
                    start, datetime.min.time()),
            )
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
