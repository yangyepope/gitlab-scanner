"""Tests for scan_resume — checkpoint persistence + recovery (task #174)."""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.db import (
    AIPlanRunRow,
    Base,
    ScanRunRow,
    make_sqlite_engine,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.services.scan_resume import (
    ResumeState,
    close_run,
    fetch_done_ai_plans,
    filter_plans,
    mark_engine_done,
    mark_phase_done,
    open_or_resume_run,
    record_ai_plan_attempt,
)


@pytest.fixture
async def sessions():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


# ── scan_runs: open/resume/close ─────────────────────────────────────


async def test_open_fresh_run_creates_row(sessions) -> None:
    async with sessions() as s:
        state = await open_or_resume_run(s, service_name="svc-a", sha="abc")
        await s.commit()
    assert state.is_resumed is False
    assert state.engines_completed == set()
    assert state.phases_completed == set()
    assert state.run_id > 0


async def test_open_with_existing_running_row_resumes_it(sessions) -> None:
    # First call: fresh row
    async with sessions() as s:
        first = await open_or_resume_run(s, service_name="svc-a", sha="abc")
        await mark_engine_done(s, run_id=first.run_id, engine_class_name="SemgrepEngine")
        await mark_phase_done(s, run_id=first.run_id, phase="knowledge")
        await s.commit()
    # Second call for same (service, sha): should reuse first row
    async with sessions() as s:
        second = await open_or_resume_run(s, service_name="svc-a", sha="abc")
        await s.commit()
    assert second.is_resumed is True
    assert second.run_id == first.run_id
    assert second.engines_completed == {"SemgrepEngine"}
    assert second.phases_completed == {"knowledge"}


async def test_completed_run_not_resumed_next_scan_starts_fresh(sessions) -> None:
    """After close_run('completed'), a subsequent scan opens a NEW row."""
    async with sessions() as s:
        first = await open_or_resume_run(s, service_name="svc-a", sha="abc")
        await close_run(s, run_id=first.run_id, status="completed")
        await s.commit()
    async with sessions() as s:
        second = await open_or_resume_run(s, service_name="svc-a", sha="abc")
        await s.commit()
    assert second.is_resumed is False
    assert second.run_id != first.run_id


async def test_different_sha_does_not_resume(sessions) -> None:
    async with sessions() as s:
        first = await open_or_resume_run(s, service_name="svc-a", sha="abc")
        await s.commit()
    async with sessions() as s:
        second = await open_or_resume_run(s, service_name="svc-a", sha="def")
        await s.commit()
    assert second.is_resumed is False
    assert second.run_id != first.run_id


async def test_mark_engine_done_is_set_semantically(sessions) -> None:
    """Marking the same engine done twice doesn't create duplicate entries."""
    async with sessions() as s:
        state = await open_or_resume_run(s, service_name="svc-a", sha="abc")
        await mark_engine_done(s, run_id=state.run_id, engine_class_name="SemgrepEngine")
        await mark_engine_done(s, run_id=state.run_id, engine_class_name="SemgrepEngine")
        await mark_engine_done(s, run_id=state.run_id, engine_class_name="TrivyEngine")
        await s.commit()
        row = (await s.scalars(select(ScanRunRow).where(ScanRunRow.id == state.run_id))).first()
    assert row.engines_completed == ["SemgrepEngine", "TrivyEngine"]


async def test_resume_count_increments(sessions) -> None:
    async with sessions() as s:
        first = await open_or_resume_run(s, service_name="svc-a", sha="abc")
        await s.commit()
    async with sessions() as s:
        await open_or_resume_run(s, service_name="svc-a", sha="abc")
        await s.commit()
    async with sessions() as s:
        third = await open_or_resume_run(s, service_name="svc-a", sha="abc")
        await s.commit()
        row = (await s.scalars(select(ScanRunRow).where(ScanRunRow.id == first.run_id))).first()
    assert row.resume_count == 2


# ── ai_plan_runs: per-plan resume ─────────────────────────────────────


async def test_fetch_done_ai_plans_returns_attempted_set(sessions) -> None:
    async with sessions() as s:
        await record_ai_plan_attempt(
            s,
            service_name="svc-a", sha="abc", engine_name="ai_sonnet",
            interface_id=1, category_name="owasp_api01_bola",
            prompt_version="v1", findings_count=3,
        )
        await record_ai_plan_attempt(
            s,
            service_name="svc-a", sha="abc", engine_name="ai_sonnet",
            interface_id=1, category_name="owasp_api02_broken_authentication",
            prompt_version="v1", findings_count=0,
        )
        await s.commit()
        done = await fetch_done_ai_plans(
            s, service_name="svc-a", sha="abc", engine_name="ai_sonnet",
        )
    assert done == {
        (1, "owasp_api01_bola", "v1"),
        (1, "owasp_api02_broken_authentication", "v1"),
    }


async def test_fetch_done_ai_plans_isolated_by_engine_and_sha(sessions) -> None:
    """ai_sonnet's done set must not leak to ai_opus or to a different SHA."""
    async with sessions() as s:
        await record_ai_plan_attempt(
            s,
            service_name="svc-a", sha="abc", engine_name="ai_sonnet",
            interface_id=1, category_name="X", prompt_version="v1",
            findings_count=0,
        )
        await s.commit()
        # ai_opus same scope → not done
        done_opus = await fetch_done_ai_plans(
            s, service_name="svc-a", sha="abc", engine_name="ai_opus",
        )
        assert done_opus == set()
        # different sha → not done
        done_other_sha = await fetch_done_ai_plans(
            s, service_name="svc-a", sha="def", engine_name="ai_sonnet",
        )
        assert done_other_sha == set()


async def test_failed_plans_are_also_in_done_set(sessions) -> None:
    """Failed attempts count as 'don't retry' — operator clears the row
    to retry, by deletion."""
    async with sessions() as s:
        await record_ai_plan_attempt(
            s,
            service_name="svc-a", sha="abc", engine_name="ai_sonnet",
            interface_id=2, category_name="X", prompt_version="v1",
            findings_count=0, outcome="failed",
        )
        await s.commit()
        done = await fetch_done_ai_plans(
            s, service_name="svc-a", sha="abc", engine_name="ai_sonnet",
        )
    assert done == {(2, "X", "v1")}


# ── filter_plans ──────────────────────────────────────────────────────


def test_filter_plans_drops_done() -> None:
    plans = [
        {"iface": 1, "cat": "a", "v": "v1"},
        {"iface": 1, "cat": "b", "v": "v1"},
        {"iface": 2, "cat": "a", "v": "v1"},
    ]
    done = {(1, "a", "v1")}
    kept, skipped = filter_plans(
        plans, done,
        key_fn=lambda p: (p["iface"], p["cat"], p["v"]),
    )
    assert skipped == 1
    assert kept == [
        {"iface": 1, "cat": "b", "v": "v1"},
        {"iface": 2, "cat": "a", "v": "v1"},
    ]


def test_filter_plans_all_done_returns_empty() -> None:
    plans = [{"iface": 1, "cat": "a", "v": "v1"}]
    done = {(1, "a", "v1")}
    kept, skipped = filter_plans(
        plans, done, key_fn=lambda p: (p["iface"], p["cat"], p["v"]),
    )
    assert kept == []
    assert skipped == 1


def test_filter_plans_nothing_done_returns_unchanged() -> None:
    plans = [{"iface": 1, "cat": "a", "v": "v1"}]
    kept, skipped = filter_plans(
        plans, set(), key_fn=lambda p: (p["iface"], p["cat"], p["v"]),
    )
    assert kept == plans
    assert skipped == 0


# ── End-to-end resume scenario ────────────────────────────────────────


async def test_end_to_end_crash_then_resume(sessions) -> None:
    """Simulated full lifecycle:
      run 1: Semgrep + Trivy + some AI plans done, then crash
      run 2: pick up where left off, AIEngine sees pre-attempted plans
    """
    # ── Run 1: partial work, no close_run() (= crashed) ──
    async with sessions() as s:
        state1 = await open_or_resume_run(s, service_name="svc-x", sha="sha1")
        await mark_engine_done(s, run_id=state1.run_id, engine_class_name="SemgrepEngine")
        await mark_engine_done(s, run_id=state1.run_id, engine_class_name="TrivyEngine")
        await mark_phase_done(s, run_id=state1.run_id, phase="knowledge")
        await record_ai_plan_attempt(
            s, service_name="svc-x", sha="sha1", engine_name="ai_sonnet",
            interface_id=10, category_name="owasp_api01_bola",
            prompt_version="v1", findings_count=2,
        )
        await record_ai_plan_attempt(
            s, service_name="svc-x", sha="sha1", engine_name="ai_sonnet",
            interface_id=10, category_name="owasp_api02_broken_authentication",
            prompt_version="v1", findings_count=0,
        )
        await s.commit()
        # no close_run() — simulating crash

    # ── Run 2: same service+sha, should pick up state ──
    async with sessions() as s:
        state2 = await open_or_resume_run(s, service_name="svc-x", sha="sha1")
        await s.commit()
    assert state2.is_resumed is True
    assert state2.run_id == state1.run_id
    assert state2.engines_completed == {"SemgrepEngine", "TrivyEngine"}
    assert state2.phases_completed == {"knowledge"}

    # AIEngine on resume queries plan-level resume set
    async with sessions() as s:
        done_ai = await fetch_done_ai_plans(
            s, service_name="svc-x", sha="sha1", engine_name="ai_sonnet",
        )
    assert done_ai == {
        (10, "owasp_api01_bola", "v1"),
        (10, "owasp_api02_broken_authentication", "v1"),
    }

    # Hypothetical post-resume plans list
    all_plans = [
        (10, "owasp_api01_bola", "v1"),
        (10, "owasp_api02_broken_authentication", "v1"),
        (10, "owasp_api03_bopla", "v1"),
        (11, "owasp_api01_bola", "v1"),
    ]
    kept, skipped = filter_plans(
        all_plans, done_ai,
        key_fn=lambda p: p,
    )
    assert skipped == 2
    assert kept == [
        (10, "owasp_api03_bopla", "v1"),
        (11, "owasp_api01_bola", "v1"),
    ]

    # ── Run 2 completes ──
    async with sessions() as s:
        await close_run(s, run_id=state2.run_id, status="completed")
        await s.commit()

    # ── Run 3: same service+sha, new fresh row ──
    async with sessions() as s:
        state3 = await open_or_resume_run(s, service_name="svc-x", sha="sha1")
        await s.commit()
    assert state3.is_resumed is False
    assert state3.run_id != state2.run_id
