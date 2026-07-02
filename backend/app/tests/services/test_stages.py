"""Tests for EngineStage adapter — roadmap A2."""
from __future__ import annotations

from pathlib import Path

from app.models import ChangeEvent, Service, ServiceChange
from app.services.engines import ScanResult
from app.services.findings import FindingInput
from app.services.pipeline import ScanContext
from app.services.stages import EngineStage


def _ctx(code_root: Path | None = Path("/src")) -> ScanContext:
    svc = Service(name="demo", repo_url="http://gl/g/p.git")
    ctx = ScanContext(sc=ServiceChange(
        service=svc, scoped_files=[],
        event=ChangeEvent(event_type="push", project_id=1, repo_url=svc.repo_url,
                          ref="main", after_sha="abc", changed_files=[], actor="t"),
    ))
    ctx.code_root = code_root
    return ctx


class _FakeEngine:
    def __init__(self, result: ScanResult):
        self._result = result
        self.calls = []

    async def scan(self, code_root, *, service_name, sha=None, **kw):
        self.calls.append((code_root, service_name, sha))
        return self._result


def _finding(rule="r"):
    return FindingInput(service_name="demo", engine="semgrep", rule_id=rule,
                        severity="HIGH", file_path="A.java", line_number=1)


async def test_engine_stage_accumulates_findings_and_maps_ok() -> None:
    f1, f2 = _finding("a"), _finding("b")
    eng = _FakeEngine(ScanResult(status="ok", findings=[f1, f2]))
    ctx = _ctx()
    res = await EngineStage(eng, "semgrep").run(ctx)
    assert res.status == "ok"
    assert ctx.findings_so_far == [f1, f2]
    assert eng.calls == [(Path("/src"), "demo", "abc")]


async def test_engine_stage_maps_skipped() -> None:
    eng = _FakeEngine(ScanResult(status="skipped", findings=[], message="no binary"))
    res = await EngineStage(eng, "codeql").run(_ctx())
    assert res.status == "skipped" and res.message == "no binary"


async def test_engine_stage_maps_timeout_and_error_to_nonfatal_error() -> None:
    for st in ("timeout", "engine_error"):
        res = await EngineStage(
            _FakeEngine(ScanResult(status=st, findings=[])), "x"
        ).run(_ctx())
        assert res.status == "error" and res.fatal is False


def test_engine_stage_unavailable_without_code_root() -> None:
    assert EngineStage(_FakeEngine(ScanResult("ok", [])), "x").is_available(
        _ctx(code_root=None)
    ) is False
    assert EngineStage(_FakeEngine(ScanResult("ok", [])), "x").is_available(
        _ctx()
    ) is True
