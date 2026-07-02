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
  - There's intentionally no time-based 'staleness' check — the operator
    decides when a stuck run is dead (DELETE the row to start fresh).

Idempotency: marking the same engine done twice is OK (the list is
a set semantically, we just append-if-absent).
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AIPlanRunRow, InterfaceRiskRunRow, ScanRunRow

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
) -> ResumeState:
    """Find an incomplete run for (service, sha) and reuse it, or open
    a fresh row. The caller is responsible for committing the session."""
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
        sha=sha,
        started_at=now,
        status="running",
        engines_completed=[],
        phases_completed={},
        resume_count=0,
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
    """Tick `phases_completed[phase] = now()` and commit-pending."""
    row = (await session.scalars(
        select(ScanRunRow).where(ScanRunRow.id == run_id)
    )).first()
    if row is None:
        return
    phases = dict(row.phases_completed or {})
    if phase not in phases:
        phases[phase] = datetime.now().isoformat()
        row.phases_completed = phases
        await session.flush()


async def mark_engine_done(
    session: AsyncSession, *, run_id: int, engine_class_name: str,
) -> None:
    """Append engine to `engines_completed` (set semantics)."""
    row = (await session.scalars(
        select(ScanRunRow).where(ScanRunRow.id == run_id)
    )).first()
    if row is None:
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
) -> None:
    """Insert an AIPlanRunRow. Idempotent via the unique constraint —
    a second attempt at the same key is a no-op (caller must catch
    IntegrityError or filter at fetch time, we just write)."""
    row = AIPlanRunRow(
        service_name=service_name,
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
) -> None:
    """Insert an InterfaceRiskRunRow resume marker. Idempotent via the
    unique constraint — caller filters at fetch time."""
    row = InterfaceRiskRunRow(
        service_name=service_name,
        sha=sha,
        interface_id=interface_id,
        prompt_version=prompt_version,
        finished_at=datetime.now(),
        outcome=outcome,
    )
    session.add(row)
    await session.flush()
