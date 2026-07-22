"""Tests for scan-run heartbeat + stale sweep (FEAT-010)."""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.db import Base, ScanRunRow, make_sqlite_engine
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.services.scan_resume import (
    beat,
    close_run,
    mark_engine_done,
    mark_phase_done,
    open_or_resume_run,
    reconcile_interrupted_runs,
    set_current_stage,
    sweep_stale_runs,
)


@pytest.fixture
async def sessions():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


async def _get(s, run_id: int) -> ScanRunRow:
    return (await s.scalars(
        select(ScanRunRow).where(ScanRunRow.id == run_id)
    )).one()


# ── heartbeat initialization ─────────────────────────────────────────


async def test_open_run_stamps_last_heartbeat(sessions) -> None:
    async with sessions() as s:
        state = await open_or_resume_run(s, service_name="svc", sha="abc")
        await s.commit()
        row = await _get(s, state.run_id)
    assert row.last_heartbeat is not None


async def test_resume_refreshes_last_heartbeat(sessions) -> None:
    async with sessions() as s:
        first = await open_or_resume_run(s, service_name="svc", sha="abc")
        # Force a stale heartbeat on the open row.
        row = await _get(s, first.run_id)
        row.last_heartbeat = datetime.now() - timedelta(hours=2)
        await s.commit()
        stale_hb = row.last_heartbeat
    async with sessions() as s:
        second = await open_or_resume_run(s, service_name="svc", sha="abc")
        await s.commit()
        row = await _get(s, second.run_id)
    assert second.run_id == first.run_id
    assert row.last_heartbeat > stale_hb


# ── beat ─────────────────────────────────────────────────────────────


async def test_beat_updates_running_row(sessions) -> None:
    async with sessions() as s:
        state = await open_or_resume_run(s, service_name="svc", sha="abc")
        row = await _get(s, state.run_id)
        row.last_heartbeat = datetime.now() - timedelta(hours=1)
        await s.commit()
        old_hb = row.last_heartbeat
    async with sessions() as s:
        await beat(s, run_id=state.run_id)
        await s.commit()
        row = await _get(s, state.run_id)
    assert row.last_heartbeat > old_hb


async def test_beat_noop_on_terminal_row(sessions) -> None:
    """A completed row must not be revived by a late beat."""
    async with sessions() as s:
        state = await open_or_resume_run(s, service_name="svc", sha="abc")
        await close_run(s, run_id=state.run_id, status="completed")
        await s.commit()
        row = await _get(s, state.run_id)
        hb_after_close = row.last_heartbeat
    async with sessions() as s:
        await beat(s, run_id=state.run_id)
        await s.commit()
        row = await _get(s, state.run_id)
    assert row.status == "completed"
    assert row.last_heartbeat == hb_after_close


async def test_beat_missing_row_is_noop(sessions) -> None:
    async with sessions() as s:
        await beat(s, run_id=999999)  # no such row
        await s.commit()


# ── sweep_stale_runs ─────────────────────────────────────────────────


async def test_sweep_marks_stale_running_as_timed_out(sessions) -> None:
    async with sessions() as s:
        state = await open_or_resume_run(s, service_name="svc", sha="abc")
        row = await _get(s, state.run_id)
        row.last_heartbeat = datetime.now() - timedelta(seconds=3600)
        await s.commit()
    async with sessions() as s:
        n = await sweep_stale_runs(s, timeout_seconds=1800)
        await s.commit()
        row = await _get(s, state.run_id)
    assert n == 1
    assert row.status == "timed_out"
    assert row.finished_at is not None


async def test_sweep_leaves_fresh_running_untouched(sessions) -> None:
    async with sessions() as s:
        state = await open_or_resume_run(s, service_name="svc", sha="abc")
        await s.commit()  # last_heartbeat = now
    async with sessions() as s:
        n = await sweep_stale_runs(s, timeout_seconds=1800)
        await s.commit()
        row = await _get(s, state.run_id)
    assert n == 0
    assert row.status == "running"


async def test_sweep_ignores_terminal_rows(sessions) -> None:
    async with sessions() as s:
        state = await open_or_resume_run(s, service_name="svc", sha="abc")
        # Old heartbeat but already completed → must not be re-marked.
        row = await _get(s, state.run_id)
        row.last_heartbeat = datetime.now() - timedelta(hours=5)
        await close_run(s, run_id=state.run_id, status="completed")
        await s.commit()
    async with sessions() as s:
        n = await sweep_stale_runs(s, timeout_seconds=1800)
        await s.commit()
        row = await _get(s, state.run_id)
    assert n == 0
    assert row.status == "completed"


async def test_sweep_falls_back_to_started_at_when_no_heartbeat(sessions) -> None:
    """Rows predating the heartbeat column (last_heartbeat NULL) are still
    swept using started_at."""
    async with sessions() as s:
        row = ScanRunRow(
            service_name="svc",
            sha="old",
            started_at=datetime.now() - timedelta(hours=3),
            status="running",
            last_heartbeat=None,
            engines_completed=[],
            phases_completed={},
            resume_count=0,
        )
        s.add(row)
        await s.commit()
        run_id = row.id
    async with sessions() as s:
        n = await sweep_stale_runs(s, timeout_seconds=1800)
        await s.commit()
        row = await _get(s, run_id)
    assert n == 1
    assert row.status == "timed_out"


async def test_sweep_no_rows_returns_zero(sessions) -> None:
    async with sessions() as s:
        n = await sweep_stale_runs(s, timeout_seconds=1800)
        await s.commit()
    assert n == 0


# ── set_current_stage (FEAT-011) ─────────────────────────────────────


async def test_set_current_stage_updates_running_row(sessions) -> None:
    async with sessions() as s:
        state = await open_or_resume_run(s, service_name="svc", sha="abc")
        await set_current_stage(s, run_id=state.run_id, stage="engine:CodeQLEngine")
        await s.commit()
        row = await _get(s, state.run_id)
    assert row.current_stage == "engine:CodeQLEngine"
    # The stage start time is stamped so the console can time the in-flight stage.
    assert row.current_stage_started_at is not None


async def test_set_current_stage_noop_on_terminal_row(sessions) -> None:
    async with sessions() as s:
        state = await open_or_resume_run(s, service_name="svc", sha="abc")
        await set_current_stage(s, run_id=state.run_id, stage="knowledge")
        await close_run(s, run_id=state.run_id, status="completed")
        await s.commit()
        row = await _get(s, state.run_id)
    # close_run clears current_stage; a later set on a terminal row is a no-op
    assert row.current_stage is None
    async with sessions() as s:
        await set_current_stage(s, run_id=state.run_id, stage="corroboration")
        await s.commit()
        row = await _get(s, state.run_id)
    assert row.current_stage is None


async def test_close_run_clears_current_stage(sessions) -> None:
    async with sessions() as s:
        state = await open_or_resume_run(s, service_name="svc", sha="abc")
        await set_current_stage(s, run_id=state.run_id, stage="finding_review")
        await s.commit()
        row = await _get(s, state.run_id)
        assert row.current_stage == "finding_review"
    async with sessions() as s:
        await close_run(s, run_id=state.run_id, status="completed")
        await s.commit()
        row = await _get(s, state.run_id)
    assert row.current_stage is None
    # Clean close also clears the stage start time (no in-flight stage left).
    assert row.current_stage_started_at is None
    assert row.status == "completed"


# ── terminal rows must not accumulate phantom progress (FIX) ─────────


async def test_mark_phase_done_noop_on_swept_row(sessions) -> None:
    """A heartbeat-starved-then-swept run must not keep ticking phases —
    that produced the 'timed_out yet every stage ✓' contradiction."""
    async with sessions() as s:
        state = await open_or_resume_run(s, service_name="svc", sha="abc")
        row = await _get(s, state.run_id)
        row.last_heartbeat = datetime.now() - timedelta(seconds=3600)
        await s.commit()
    async with sessions() as s:
        await sweep_stale_runs(s, timeout_seconds=1800)  # → timed_out
        await s.commit()
    async with sessions() as s:
        # Scan coroutine, still alive, tries to record a later phase.
        await mark_phase_done(s, run_id=state.run_id, phase="knowledge")
        await mark_engine_done(s, run_id=state.run_id, engine_class_name="AISonnetEngine")
        await s.commit()
        row = await _get(s, state.run_id)
    assert row.status == "timed_out"
    assert "knowledge" not in (row.phases_completed or {})
    assert "AISonnetEngine" not in (row.engines_completed or [])


# ── background sweep loop wiring (main._sweep_loop) ──────────────────

async def test_sweep_loop_reclaims_stale_row(sessions, monkeypatch) -> None:
    """The lifespan sweeper task actually flips a stale running row."""
    import asyncio
    import types

    from app.core.config import settings
    from app.main import _sweep_loop

    monkeypatch.setattr(settings, "SCAN_STALE_SWEEP_INTERVAL_SECONDS", 1)
    monkeypatch.setattr(settings, "SCAN_HEARTBEAT_TIMEOUT_SECONDS", 60)

    async with sessions() as s:
        state = await open_or_resume_run(s, service_name="svc", sha="abc")
        row = await _get(s, state.run_id)
        row.last_heartbeat = datetime.now() - timedelta(seconds=3600)
        await s.commit()

    app = types.SimpleNamespace(state=types.SimpleNamespace(session_factory=sessions))
    task = asyncio.create_task(_sweep_loop(app))
    try:
        for _ in range(30):  # up to ~3s
            await asyncio.sleep(0.1)
            async with sessions() as s:
                row = await _get(s, state.run_id)
            if row.status == "timed_out":
                break
    finally:
        task.cancel()
        import contextlib
        with contextlib.suppress(asyncio.CancelledError):
            await task
    assert row.status == "timed_out"



# ── reconcile_interrupted_runs + startup auto-resume (FIX-009) ────────


async def test_reconcile_marks_running_as_interrupted(sessions) -> None:
    async with sessions() as s:
        a = await open_or_resume_run(s, service_name="svc-a", sha="s1")
        await set_current_stage(s, run_id=a.run_id, stage="engine:ai_sonnet")
        b = await open_or_resume_run(s, service_name="svc-b", sha="s2")
        # a terminal row must be left alone
        c = await open_or_resume_run(s, service_name="svc-c", sha="s3")
        await close_run(s, run_id=c.run_id, status="completed")
        await s.commit()

    async with sessions() as s:
        out = await reconcile_interrupted_runs(s)
        await s.commit()

    names = sorted(r["service_name"] for r in out)
    assert names == ["svc-a", "svc-b"]          # only the running ones
    async with sessions() as s:
        ra = await _get(s, a.run_id)
        rc = await _get(s, c.run_id)
    assert ra.status == "interrupted"
    assert ra.current_stage == "engine:ai_sonnet"   # preserved (shows where it died)
    assert ra.finished_at is not None
    assert rc.status == "completed"                  # terminal untouched


async def test_reconcile_empty_returns_nothing(sessions) -> None:
    async with sessions() as s:
        out = await reconcile_interrupted_runs(s)
        await s.commit()
    assert out == []


async def test_resume_interrupted_dispatches_resumable_only() -> None:
    """_resume_interrupted re-dispatches real-sha runs whose service is in the
    manifest, and skips synthetic (manual-) shas + unknown services."""
    import types
    from app.main import _resume_interrupted
    from app.models import Service, ServiceGroup
    from app.services.manifest import ServiceGroupManifest

    submitted: list = []

    class _Coord:
        async def submit(self, sc):
            submitted.append(sc)

    manifest = ServiceGroupManifest(groups=[
        ServiceGroup(name="g", services=[
            Service(name="svc-a", repo_url="http://x/a.git", ref="develop"),
        ]),
    ])
    app = types.SimpleNamespace(
        state=types.SimpleNamespace(manifest=manifest, coordinator=_Coord()),
    )
    interrupted = [
        {"id": 1, "service_name": "svc-a", "sha": "a" * 40},          # resumable
        {"id": 2, "service_name": "svc-a", "sha": "manual-20260101"},  # synthetic → skip
        {"id": 3, "service_name": "gone", "sha": "b" * 40},            # not in manifest → skip
    ]
    await _resume_interrupted(app, interrupted)

    assert len(submitted) == 1
    sc = submitted[0]
    assert sc.service.name == "svc-a"
    assert sc.event.after_sha == "a" * 40
    assert sc.event.ref == "develop"       # resumes on the service's branch
