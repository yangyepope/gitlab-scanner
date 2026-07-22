"""Scan-resume checkpoint store (task #174).

Two tables back this:

  - `scan_runs`     — one row per (service, sha, started_at), tracks
                       which ENGINES finished and which PRE-SCAN
                       PHASES (knowledge_done, dep_analysis_done, ...)
                       finished.
  - `ai_plan_runs`  — one row per AI plan (engine × interface × category
                       × prompt_version), records "this plan was already
                       attempted, don't redo".

Resume policy:

  - On scan start, find the *most recent* incomplete run for
    (service, sha). If found → reuse it (bump `resume_count`).
    Otherwise create a new row.
  - 'Incomplete' = `status='running'`. Crashes leave `running` rows
    behind; we just take them over (set `resume_count += 1`).
  - Liveness: `open_or_resume_run` stamps `last_heartbeat`, and a per-scan
    heartbeat task (`beat`) refreshes it while the scan runs. A background
    sweeper (`sweep_stale_runs`) marks any running row whose heartbeat (or
    `started_at`, when never beaten) is older than the configured timeout as
    `status='timed_out'` — so a scan whose process died without closing its
    row doesn't sit at 'running' forever. A live-but-slow scan keeps beating,
    so it is never swept.

Idempotency: marking the same engine done twice is OK (the list is
a set semantically, we just append-if-absent).
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Iterable

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    AIPlanRunRow,
    InterfaceRiskRunRow,
    ScanEngineRunRow,
    ScanRunRow,
)

if TYPE_CHECKING:
    # 仅类型标注用;运行期只读 event 的属性,不需要导入实体,规避潜在循环导入。
    from app.models.event import ChangeEvent

logger = logging.getLogger(__name__)


@dataclass
class ResumeState:
    """What a fresh scan inherits from any prior incomplete run."""

    run_id: int
    is_resumed: bool
    engines_completed: set[str] = field(default_factory=set)
    phases_completed: set[str] = field(default_factory=set)

    def engine_done(self, engine_class_name: str) -> bool:
        return engine_class_name in self.engines_completed

    def phase_done(self, phase: str) -> bool:
        return phase in self.phases_completed


async def open_or_resume_run(
    session: AsyncSession,
    *,
    service_name: str,
    sha: str,
    now: datetime | None = None,
    event: "ChangeEvent | None" = None,
    project: str = "default",
) -> ResumeState:
    """Find an incomplete run for (service, sha) and reuse it, or open
    a fresh row. The caller is responsible for committing the session.

    `event`(可选):本次扫描的触发事件。仅在**开新行**时用来落触发来源
    (trigger_type/actor/ref/mr_iid/triggered_at);resume 已有行时**不覆盖**——
    首次是什么触发的就保持什么。默认 None 以兼容测试与极端降级路径。"""
    now = now or datetime.now()
    prior = (await session.scalars(
        select(ScanRunRow)
        .where(
            ScanRunRow.service_name == service_name,
            ScanRunRow.sha == sha,
            ScanRunRow.status == "running",
        )
        .order_by(ScanRunRow.started_at.desc())
        .limit(1)
    )).first()

    if prior is not None:
        prior.resume_count = (prior.resume_count or 0) + 1
        prior.last_heartbeat = now
        await session.flush()
        engines = set(prior.engines_completed or [])
        phases = set((prior.phases_completed or {}).keys())
        logger.info(
            "scan resume: service=%s sha=%s run_id=%d resume_count=%d "
            "engines_done=%d phases_done=%d",
            service_name, sha[:8], prior.id, prior.resume_count,
            len(engines), len(phases),
        )
        return ResumeState(
            run_id=prior.id,
            is_resumed=True,
            engines_completed=engines,
            phases_completed=phases,
        )

    row = ScanRunRow(
        service_name=service_name,
        project=project,
        sha=sha,
        started_at=now,
        status="running",
        last_heartbeat=now,
        engines_completed=[],
        phases_completed={},
        resume_count=0,
        # 触发来源:manual 合成事件落 'manual',否则用 webhook 的 event_type。
        # event 缺失(降级路径/测试)时全部留 NULL。
        trigger_type=(
            None if event is None
            else ("manual" if event.manual else event.event_type)
        ),
        trigger_actor=None if event is None else event.actor,
        trigger_ref=None if event is None else event.ref,
        trigger_mr_iid=None if event is None else event.mr_iid,
        triggered_at=None if event is None else event.triggered_at,
    )
    session.add(row)
    await session.flush()
    logger.info(
        "scan resume: service=%s sha=%s run_id=%d (fresh)",
        service_name, sha[:8], row.id,
    )
    return ResumeState(run_id=row.id, is_resumed=False)


async def mark_phase_done(
    session: AsyncSession, *, run_id: int, phase: str,
) -> None:
    """Tick `phases_completed[phase] = now()` and commit-pending.

    No-op on a terminal row (mirrors `set_current_stage`): once the sweeper
    marked a run 'timed_out' (or it failed/aborted), we must not keep stamping
    phase progress on it — that produced the "timed_out yet every stage ✓"
    contradiction (a heartbeat-starved but still-running scan kept ticking
    phases after the row was reaped)."""
    row = (await session.scalars(
        select(ScanRunRow).where(ScanRunRow.id == run_id)
    )).first()
    if row is None or row.status != "running":
        return
    phases = dict(row.phases_completed or {})
    if phase not in phases:
        phases[phase] = datetime.now().isoformat()
        row.phases_completed = phases
        await session.flush()


async def mark_engine_done(
    session: AsyncSession, *, run_id: int, engine_class_name: str,
) -> None:
    """Append engine to `engines_completed` (set semantics).

    No-op on a terminal row — same reason as `mark_phase_done`."""
    row = (await session.scalars(
        select(ScanRunRow).where(ScanRunRow.id == run_id)
    )).first()
    if row is None or row.status != "running":
        return
    engines = list(row.engines_completed or [])
    if engine_class_name not in engines:
        engines.append(engine_class_name)
        row.engines_completed = engines
        await session.flush()


async def close_run(
    session: AsyncSession, *, run_id: int, status: str = "completed",
) -> None:
    """Mark the run finished. `status` should be 'completed' on
    success or 'failed' if a fatal step bailed."""
    row = (await session.scalars(
        select(ScanRunRow).where(ScanRunRow.id == run_id)
    )).first()
    if row is None:
        return
    row.status = status
    row.finished_at = datetime.now()
    # Clear the stage marker only on a clean finish. On failure/timeout/abort
    # we keep the last stage so the console shows WHERE the scan stopped.
    if status == "completed":
        row.current_stage = None
        row.current_stage_started_at = None
    await session.flush()


async def set_current_stage(
    session: AsyncSession, *, run_id: int, stage: str,
) -> None:
    """Record the stage currently executing on a running run (FEAT-011).

    No-op if the row is gone or already terminal — we never touch a
    completed/timed_out/aborted row. The caller commits."""
    row = (await session.scalars(
        select(ScanRunRow).where(ScanRunRow.id == run_id)
    )).first()
    if row is None or row.status != "running":
        return
    row.current_stage = stage
    row.current_stage_started_at = datetime.now()
    await session.flush()


async def beat(session: AsyncSession, *, run_id: int) -> None:
    """Refresh `last_heartbeat=now` on a running run row (liveness ping).

    No-op if the row is gone or already terminal — we never revive a
    completed/timed_out/aborted row. The caller commits."""
    row = (await session.scalars(
        select(ScanRunRow).where(ScanRunRow.id == run_id)
    )).first()
    if row is None or row.status != "running":
        return
    row.last_heartbeat = datetime.now()
    await session.flush()


async def reconcile_interrupted_runs(
    session: AsyncSession, *, now: datetime | None = None,
) -> list[dict]:
    """Mark scan_runs still 'running' at process startup as 'interrupted'.

    A freshly-booted process cannot own any in-flight scan, so every row still
    'running' is an orphan from a crash/restart. Converge them to a terminal
    status IMMEDIATELY (instead of waiting up to SCAN_HEARTBEAT_TIMEOUT_SECONDS
    for the sweeper) and return their (id, service_name, sha) so the caller can
    optionally re-dispatch each to resume from its checkpoints (ai_plan_runs /
    interface_risk_runs). `current_stage` is preserved (shows where it died).
    Caller commits.
    """
    now = now or datetime.now()
    rows = (await session.scalars(
        select(ScanRunRow).where(ScanRunRow.status == "running")
    )).all()
    out: list[dict] = []
    for r in rows:
        r.status = "interrupted"
        r.finished_at = now
        out.append({"id": r.id, "service_name": r.service_name, "sha": r.sha})
    if out:
        await session.flush()
        logger.warning(
            "startup: reconciled %d interrupted scan run(s) (orphaned by "
            "crash/restart): %s",
            len(out), [f'{r["service_name"]}@{r["sha"][:8]}' for r in out],
        )
    return out


async def purge_run_data(
    session: AsyncSession, *, service_name: str, sha: str,
) -> dict[str, int]:
    """Delete all resume/checkpoint state for one (service, sha) so the next
    scan re-does everything from scratch (FEAT-012 cache eviction).

    Clears `ai_plan_runs` + `interface_risk_runs` (the per-plan / per-interface
    resume markers that otherwise make a re-scan of the same sha skip AI +
    risk work) and the `scan_runs` rows (scan_engine_runs cascade via FK).
    Does NOT touch `findings` — those dedup/update on the next scan. Caller
    commits."""
    counts: dict[str, int] = {}
    for label, model in (
        ("ai_plan_runs", AIPlanRunRow),
        ("interface_risk_runs", InterfaceRiskRunRow),
        ("scan_runs", ScanRunRow),
    ):
        res = await session.execute(
            delete(model).where(
                model.service_name == service_name,
                model.sha == sha,
            )
        )
        counts[label] = res.rowcount or 0
    return counts


async def sweep_stale_runs(
    session: AsyncSession,
    *,
    timeout_seconds: float,
    now: datetime | None = None,
) -> int:
    """Mark running rows with no recent heartbeat as 'timed_out'.

    A running row is stale when `COALESCE(last_heartbeat, started_at)` is
    older than `timeout_seconds`. The COALESCE fallback covers rows created
    before the heartbeat column existed and rows whose scan died before the
    first beat. Returns the number of rows swept. The caller commits."""
    now = now or datetime.now()
    cutoff = now - timedelta(seconds=timeout_seconds)
    result = await session.execute(
        update(ScanRunRow)
        .where(
            ScanRunRow.status == "running",
            func.coalesce(ScanRunRow.last_heartbeat, ScanRunRow.started_at) < cutoff,
        )
        .values(status="timed_out", finished_at=now)
    )
    n = result.rowcount or 0
    if n:
        logger.info(
            "scan sweep: marked %d stale running run(s) as timed_out "
            "(no heartbeat for >%ss)",
            n, timeout_seconds,
        )
    return n


# ── Per-engine cost + timing (FEAT-009) ───────────────────────────────


async def record_engine_run(
    session: AsyncSession,
    *,
    run_id: int,
    engine_name: str,
    elapsed_seconds: float,
    findings_count: int = 0,
    status: str = "ok",
    input_tokens: int | None = None,
    output_tokens: int | None = None,
    model: str | None = None,
) -> None:
    """Upsert one (scan_run, engine) cost row.

    Idempotent on re-run of the same engine (unique scan_run_id+engine_name):
    the latest timing/token values overwrite the prior row. `engine_name`
    matches the value used in scan_runs.engines_completed plus the post-engine
    LLM phases ('finding_review', 'risk_classify')."""
    existing = (await session.scalars(
        select(ScanEngineRunRow).where(
            ScanEngineRunRow.scan_run_id == run_id,
            ScanEngineRunRow.engine_name == engine_name,
        )
    )).first()
    if existing is not None:
        existing.elapsed_seconds = elapsed_seconds
        existing.findings_count = findings_count
        existing.status = status
        existing.input_tokens = input_tokens
        existing.output_tokens = output_tokens
        existing.model = model
        existing.finished_at = datetime.now()
    else:
        session.add(ScanEngineRunRow(
            scan_run_id=run_id,
            engine_name=engine_name,
            elapsed_seconds=elapsed_seconds,
            findings_count=findings_count,
            status=status,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            model=model,
            finished_at=datetime.now(),
        ))
    await session.flush()


# ── AI plan-level resume ──────────────────────────────────────────────


async def fetch_done_ai_plans(
    session: AsyncSession,
    *,
    service_name: str,
    sha: str,
    engine_name: str,
) -> set[tuple[int, str, str]]:
    """Set of (interface_id, category_name, prompt_version) already
    attempted for this (service, sha, engine). AIEngine filters its
    plan list with this — any plan whose key is in the set is skipped.

    Both 'completed' and 'failed' outcomes are returned: failed plans
    cost gateway tokens last time, no reason to keep paying. Operator
    can DELETE rows from `ai_plan_runs` to retry.
    """
    rows = (await session.scalars(
        select(AIPlanRunRow).where(
            AIPlanRunRow.service_name == service_name,
            AIPlanRunRow.sha == sha,
            AIPlanRunRow.engine_name == engine_name,
        )
    )).all()
    return {
        (r.interface_id, r.category_name, r.prompt_version)
        for r in rows
    }


async def record_ai_plan_attempt(
    session: AsyncSession,
    *,
    service_name: str,
    sha: str,
    engine_name: str,
    interface_id: int,
    category_name: str,
    prompt_version: str,
    findings_count: int,
    outcome: str = "completed",
    project: str = "default",
) -> None:
    """Insert an AIPlanRunRow. Idempotent via the unique constraint —
    a second attempt at the same key is a no-op (caller must catch
    IntegrityError or filter at fetch time, we just write)."""
    row = AIPlanRunRow(
        service_name=service_name,
        project=project,
        sha=sha,
        engine_name=engine_name,
        interface_id=interface_id,
        category_name=category_name,
        prompt_version=prompt_version,
        finished_at=datetime.now(),
        findings_count=findings_count,
        outcome=outcome,
    )
    session.add(row)
    await session.flush()


def filter_plans(
    plans: list,
    done_keys: set[tuple[int, str, str]],
    *,
    key_fn,
) -> tuple[list, int]:
    """Drop plans whose key is in `done_keys`. Returns (kept, skipped_count)."""
    kept = [p for p in plans if key_fn(p) not in done_keys]
    return kept, len(plans) - len(kept)


# ── Interface risk classification resume (risk phase) ─────────────────


async def fetch_done_risk_classifications(
    session: AsyncSession,
    *,
    service_name: str,
    sha: str,
    prompt_version: str,
) -> set[int]:
    """Set of interface_ids already risk-classified for this
    (service, sha, prompt_version). The risk phase skips these.

    Both 'completed'/'failed'/'prefilter' outcomes returned — a failed
    LLM call cost tokens last time; operator can DELETE rows from
    `interface_risk_runs` to force a retry.
    """
    rows = (await session.scalars(
        select(InterfaceRiskRunRow).where(
            InterfaceRiskRunRow.service_name == service_name,
            InterfaceRiskRunRow.sha == sha,
            InterfaceRiskRunRow.prompt_version == prompt_version,
        )
    )).all()
    return {r.interface_id for r in rows}


async def record_risk_classification_attempt(
    session: AsyncSession,
    *,
    service_name: str,
    sha: str,
    interface_id: int,
    prompt_version: str,
    outcome: str = "completed",
    project: str = "default",
) -> None:
    """Insert an InterfaceRiskRunRow resume marker. Idempotent via the
    unique constraint — caller filters at fetch time."""
    row = InterfaceRiskRunRow(
        service_name=service_name,
        project=project,
        sha=sha,
        interface_id=interface_id,
        prompt_version=prompt_version,
        finished_at=datetime.now(),
        outcome=outcome,
    )
    session.add(row)
    await session.flush()
