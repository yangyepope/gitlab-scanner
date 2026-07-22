"""Tests for scan-run trigger metadata persistence
(FEAT:扫描任务触发来源记录与展示).

open_or_resume_run 在**开新行**时把触发来源(trigger_type/actor/ref/mr_iid/
triggered_at)从 ChangeEvent 落到 scan_runs;resume 已有行时**不覆盖**。
"""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import Base, ScanRunRow, make_sqlite_engine
from app.models.event import ChangeEvent
from app.services.scan_resume import open_or_resume_run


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


def _push_event(sha: str) -> ChangeEvent:
    """真实 GitLab push webhook 事件。"""
    return ChangeEvent(
        event_type="push",
        project_id=1,
        repo_url="http://gitlab/x/repo.git",
        ref="main",
        after_sha=sha,
        actor="alice",
    )


def _mr_event(sha: str) -> ChangeEvent:
    """真实 GitLab merge_request webhook 事件。"""
    return ChangeEvent(
        event_type="merge_request",
        project_id=1,
        repo_url="http://gitlab/x/repo.git",
        ref="feature/login",
        after_sha=sha,
        actor="bob",
        mr_iid=42,
        target_branch="main",
        mr_action="open",
    )


def _manual_event(sha: str) -> ChangeEvent:
    """控制台 /admin/scan 合成事件:event_type 仍是 push,但 manual=True。"""
    return ChangeEvent(
        event_type="push",
        project_id=0,
        repo_url="http://gitlab/x/repo.git",
        ref="develop",
        after_sha=sha,
        actor="admin",
        manual=True,
    )


# ── 开新行落触发来源 ──────────────────────────────────────────────────


async def test_push_event_records_trigger(sessions) -> None:
    async with sessions() as s:
        ev = _push_event("a" * 40)
        state = await open_or_resume_run(
            s, service_name="svc", sha="a" * 40, event=ev,
        )
        await s.commit()
        row = await _get(s, state.run_id)
    assert row.trigger_type == "push"
    assert row.trigger_actor == "alice"
    assert row.trigger_ref == "main"
    assert row.trigger_mr_iid is None
    assert row.triggered_at == ev.triggered_at


async def test_merge_request_event_records_mr_iid(sessions) -> None:
    async with sessions() as s:
        ev = _mr_event("b" * 40)
        state = await open_or_resume_run(
            s, service_name="svc", sha="b" * 40, event=ev,
        )
        await s.commit()
        row = await _get(s, state.run_id)
    assert row.trigger_type == "merge_request"
    assert row.trigger_actor == "bob"
    assert row.trigger_ref == "feature/login"
    assert row.trigger_mr_iid == 42


async def test_manual_event_records_manual_type(sessions) -> None:
    """manual=True 的合成事件即便 event_type='push',也落 trigger_type='manual'。"""
    async with sessions() as s:
        ev = _manual_event("c" * 40)
        state = await open_or_resume_run(
            s, service_name="svc", sha="c" * 40, event=ev,
        )
        await s.commit()
        row = await _get(s, state.run_id)
    assert row.trigger_type == "manual"
    assert row.trigger_actor == "admin"


async def test_no_event_leaves_trigger_null(sessions) -> None:
    """降级路径 / 老调用不传 event 时,触发字段全部 NULL(不报错)。"""
    async with sessions() as s:
        state = await open_or_resume_run(s, service_name="svc", sha="d" * 40)
        await s.commit()
        row = await _get(s, state.run_id)
    assert row.trigger_type is None
    assert row.trigger_actor is None
    assert row.trigger_ref is None
    assert row.trigger_mr_iid is None
    assert row.triggered_at is None


# ── resume 不覆盖首次触发来源 ─────────────────────────────────────────


async def test_resume_does_not_overwrite_trigger(sessions) -> None:
    """首次由 push(alice)触发;进程崩溃后被手动重扫(admin)接管同一行,
    触发来源必须保持首次的 push/alice,不被 resume 改写。"""
    sha = "e" * 40
    async with sessions() as s:
        first = await open_or_resume_run(
            s, service_name="svc", sha=sha, event=_push_event(sha),
        )
        await s.commit()

    async with sessions() as s:
        # 同 (service, sha) 且原行仍 running → resume 接管,带的是 manual 事件
        second = await open_or_resume_run(
            s, service_name="svc", sha=sha, event=_manual_event(sha),
        )
        await s.commit()
        row = await _get(s, second.run_id)

    assert second.run_id == first.run_id       # 同一行
    assert second.is_resumed is True
    assert row.resume_count == 1
    # 触发来源保持首次 push/alice,未被第二次的 manual/admin 覆盖
    assert row.trigger_type == "push"
    assert row.trigger_actor == "alice"
