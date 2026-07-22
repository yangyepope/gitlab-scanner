"""DAST scan orchestration (FEAT-035) — the out-of-band active-scan track.

Separate from the SAST pipeline (parser → coordinator → RealScanner), which
is source-driven. A DAST scan is target-driven: authorize → run the DAST
engines against the running target → persist findings.

`run_dast_scan` is the single entry point (called by the admin trigger as a
background task):

  1. Resolve the scope gate (`resolve_dast_target`). Refused → record a
     `skipped` dast_runs row carrying the reason (a distinguishable audit
     row, not a silent no-op — FIX-007). No packets are sent.
  2. Authorized → open a `running` dast_runs row, run each enabled DAST
     engine against the target, upsert findings (scan_run_id=None, so they
     dedup/appear without touching the SAST finding_scan_runs table), and
     close the row `completed` with per-engine results.

Per-engine failures are isolated (each engine returns a ScanResult, never
raises); the run still completes. Only an unexpected orchestration error
closes the row `failed`.
"""
from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models import DastRunRow
from app.services.findings.writer import upsert_finding
from app.services.dast.nuclei import NucleiEngine
from app.services.dast.zap import ZapEngine
from app.services.dast.sqlmap import SqlmapEngine
from app.services.dast.scope import resolve_dast_target

logger = logging.getLogger(__name__)


async def reconcile_interrupted_dast_runs(
    session: AsyncSession, *, now: datetime | None = None,
) -> int:
    """Mark dast_runs still 'running' at startup as 'interrupted' (FIX-009).

    A crash/restart mid-DAST-scan leaves an orphaned 'running' row (no except
    or finally runs when the process is killed). Unlike scan_runs there is no
    heartbeat sweeper for dast_runs, so a boot-time sweep is the only reaper —
    every row still 'running' cannot belong to this fresh process. We don't
    auto-resume DAST (targets/authorization may have changed); the operator
    re-triggers. Caller commits."""
    now = now or datetime.now()
    rows = (await session.scalars(
        select(DastRunRow).where(DastRunRow.status == "running")
    )).all()
    for r in rows:
        r.status = "interrupted"
        r.finished_at = now
        if not r.skip_reason:
            r.skip_reason = "interrupted_by_restart"
    if rows:
        await session.flush()
        logger.warning(
            "startup: reconciled %d interrupted DAST run(s) orphaned by "
            "crash/restart", len(rows),
        )
    return len(rows)


def _build_dast_engines() -> list:
    """The active DAST engine roster. Each engine handles its own
    missing-binary / missing-docker degradation (→ skipped)."""
    return [NucleiEngine(), ZapEngine(), SqlmapEngine()]


async def run_dast_scan(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    project: str,
    service_name: str,
    triggered_by: str | None = None,
) -> int:
    """Run a DAST scan for one service. Returns the dast_runs row id.

    Never raises for expected conditions (unauthorized, engine failure);
    those are recorded on the row. A truly unexpected error is logged and
    the row is closed `failed`.
    """
    now = datetime.now()

    # 1. Authorization gate — refused attempts are recorded, not silent.
    async with session_factory() as session:
        decision = await resolve_dast_target(
            session, project=project, service_name=service_name,
        )
        if not decision.allowed:
            row = DastRunRow(
                project=project, service_name=service_name,
                target_url=None, status="skipped",
                skip_reason=decision.reason, engines=[], findings_total=0,
                triggered_by=triggered_by, started_at=now, finished_at=now,
            )
            session.add(row)
            await session.commit()
            logger.info(
                "dast scan refused: service=%s project=%s reason=%s",
                service_name, project, decision.reason,
            )
            return row.id

        target_url = decision.base_url
        row = DastRunRow(
            project=project, service_name=service_name,
            target_url=target_url, status="running", engines=[],
            findings_total=0, triggered_by=triggered_by, started_at=now,
        )
        session.add(row)
        await session.commit()
        run_id = row.id

    logger.info(
        "dast scan starting: service=%s project=%s target=%s run_id=%d",
        service_name, project, target_url, run_id,
    )

    # 2. Run engines + persist. Each engine is isolated so one crashing
    #    (or a bad binary path raising PermissionError etc.) can't skip the
    #    rest or abort the run. CancelledError (process shutdown / task
    #    cancel) is re-raised after converging the row so it never sticks at
    #    'running' (FIX-006/009).
    engine_results: list[dict] = []
    findings_total = 0
    final_status = "completed"
    cancelled = False
    try:
        for engine in _build_dast_engines():
            engine_name = getattr(engine, "engine_name", type(engine).__name__)
            started = time.monotonic()
            try:
                result = await engine.scan(
                    target_url, service_name=service_name, project=project,
                )
                elapsed = time.monotonic() - started
                persisted = 0
                if result.status == "ok":
                    async with session_factory() as session:
                        for finding in result.findings:
                            await upsert_finding(
                                session, finding=finding,
                                sha=f"dast:{target_url}", scan_run_id=None,
                            )
                            persisted += 1
                        await session.commit()
                findings_total += persisted
                engine_results.append({
                    "engine": engine_name,
                    "status": result.status,
                    "findings": persisted,
                    "elapsed_seconds": round(elapsed, 2),
                    "message": result.message or "",
                })
                logger.info(
                    "dast engine done: run_id=%d engine=%s status=%s findings=%d",
                    run_id, engine_name, result.status, persisted,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                # Per-engine isolation: record the failure, keep going.
                engine_results.append({
                    "engine": engine_name, "status": "engine_error",
                    "findings": 0,
                    "elapsed_seconds": round(time.monotonic() - started, 2),
                    "message": f"unexpected: {exc}",
                })
                logger.exception(
                    "dast engine crashed: run_id=%d engine=%s", run_id, engine_name,
                )
    except asyncio.CancelledError:
        cancelled = True
        final_status = "interrupted"
        raise
    except Exception:
        # Something outside the per-engine guard failed (e.g. engine
        # construction). Mark failed; the background task's done-callback logs.
        final_status = "failed"
        logger.exception("dast scan failed: run_id=%d", run_id)
    finally:
        # 3. Single exit — success, failure, and cancellation all converge the
        #    row so it never sticks at 'running' (FIX-006).
        async with session_factory() as session:
            row = await session.get(DastRunRow, run_id)
            if row is not None:
                row.status = final_status
                row.engines = engine_results
                row.findings_total = findings_total
                row.finished_at = datetime.now()
                if cancelled:
                    row.skip_reason = "cancelled"
                await session.commit()
        logger.info(
            "dast scan done: run_id=%d status=%s findings_total=%d",
            run_id, final_status, findings_total,
        )
    return run_id
