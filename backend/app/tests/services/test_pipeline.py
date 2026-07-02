"""Tests for pipeline primitives — roadmap A1 (Stage / ScanContext / Pipeline)."""
from __future__ import annotations

import asyncio

import pytest

from app.models import ChangeEvent, Service, ServiceChange
from app.services.pipeline import (
    Pipeline,
    PipelineConfigError,
    ScanContext,
    StageResult,
)


def _ctx(service_name: str = "svc", sha: str = "abc123") -> ScanContext:
    svc = Service(name=service_name, repo_url="http://gitlab.example/g/p.git")
    return ScanContext(sc=ServiceChange(
        service=svc, scoped_files=[],
        event=ChangeEvent(
            event_type="push", project_id=1, repo_url=svc.repo_url,
            ref="main", after_sha=sha, changed_files=[], actor="t",
        ),
    ))


class _Stage:
    """Configurable stub stage recording run order."""

    def __init__(
        self, name: str, log: list[str], *,
        available: bool = True, raises: Exception | None = None,
        result: StageResult | None = None, delay: float = 0.0,
    ) -> None:
        self.name = name
        self._log = log
        self._available = available
        self._raises = raises
        self._result = result or StageResult(status="ok")
        self._delay = delay

    def is_available(self, ctx: ScanContext) -> bool:
        return self._available

    async def run(self, ctx: ScanContext) -> StageResult:
        if self._delay:
            await asyncio.sleep(self._delay)
        self._log.append(self.name)
        if self._raises:
            raise self._raises
        return self._result


# ── ScanContext ──────────────────────────────────────────────────────


def test_context_derives_service_and_sha() -> None:
    ctx = _ctx(service_name="tap", sha="deadbeef")
    assert ctx.service_name == "tap"
    assert ctx.sha == "deadbeef"
    assert ctx.code_root is None and ctx.metadata == {}


# ── construction validation (config errors fail at startup) ─────────


def test_duplicate_stage_name_rejected() -> None:
    log: list[str] = []
    with pytest.raises(PipelineConfigError, match="duplicate"):
        Pipeline([_Stage("a", log), [_Stage("b", log), _Stage("a", log)]])


def test_empty_stage_name_rejected() -> None:
    with pytest.raises(PipelineConfigError, match="empty name"):
        Pipeline([_Stage("", [])])


# ── sequential / parallel semantics ──────────────────────────────────


async def test_sequential_order_preserved() -> None:
    log: list[str] = []
    p = Pipeline([_Stage("one", log), _Stage("two", log), _Stage("three", log)])
    results = await p.run(_ctx())
    assert log == ["one", "two", "three"]
    assert all(r.status == "ok" for r in results.values())


async def test_parallel_group_runs_concurrently() -> None:
    # Two stages sleeping 0.15s each: parallel wall-clock must be well
    # under the 0.3s a sequential run would take.
    log: list[str] = []
    p = Pipeline([[_Stage("a", log, delay=0.15), _Stage("b", log, delay=0.15)]])
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    results = await p.run(_ctx())
    assert loop.time() - t0 < 0.28
    assert set(results) == {"a", "b"}


# ── skip / error / fatal semantics ───────────────────────────────────


async def test_unavailable_stage_skipped_not_run() -> None:
    log: list[str] = []
    p = Pipeline([_Stage("gone", log, available=False), _Stage("next", log)])
    results = await p.run(_ctx())
    assert results["gone"].status == "skipped"
    assert log == ["next"]           # skipped stage's run() never called


async def test_error_isolated_and_pipeline_continues() -> None:
    log: list[str] = []
    p = Pipeline([_Stage("boom", log, raises=RuntimeError("x")), _Stage("after", log)])
    results = await p.run(_ctx())
    assert results["boom"].status == "error"
    assert results["after"].status == "ok"    # engines soft-fail today; same here


async def test_fatal_result_stops_pipeline() -> None:
    log: list[str] = []
    p = Pipeline([
        _Stage("fetch", log, result=StageResult(status="error", fatal=True)),
        _Stage("never", log),
    ])
    results = await p.run(_ctx())
    assert "never" not in results
    assert log == ["fetch"]


async def test_cancellation_propagates() -> None:
    # Supersession cancels the scan — CancelledError must escape, not be
    # converted into an error result.
    log: list[str] = []

    class _Hanging(_Stage):
        async def run(self, ctx):
            await asyncio.sleep(30)
            return StageResult(status="ok")

    p = Pipeline([_Hanging("hang", log)])
    task = asyncio.ensure_future(p.run(_ctx()))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_is_available_raising_is_contained() -> None:
    log: list[str] = []

    class _BadProbe(_Stage):
        def is_available(self, ctx):
            raise ValueError("probe broke")

    p = Pipeline([_BadProbe("probe", log), _Stage("after", log)])
    results = await p.run(_ctx())
    assert results["probe"].status == "error"
    assert results["after"].status == "ok"
