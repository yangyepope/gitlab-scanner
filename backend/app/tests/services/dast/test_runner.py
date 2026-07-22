"""Tests for run_dast_scan orchestration (FEAT-035)."""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker

import app.services.dast.runner as runner_mod
from app.core.config import settings
from app.db import Base, make_sqlite_engine
from app.db.models import DastRunRow, ServiceRecordRow
from app.services.engines._base import ScanResult
from app.services.findings import FindingInput
from app.services.findings.writer import FindingRow
from app.services.dast.runner import run_dast_scan

TARGET = "http://staging.acme.internal"


@pytest.fixture
async def factory():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest.fixture(autouse=True)
def _enable_dast():
    snap = {
        "DAST_ENABLED": settings.DAST_ENABLED,
        "DAST_SCOPE_ALLOWLIST": settings.DAST_SCOPE_ALLOWLIST,
    }
    settings.DAST_ENABLED = True
    settings.DAST_SCOPE_ALLOWLIST = ["staging.acme.internal"]
    yield
    for k, v in snap.items():
        setattr(settings, k, v)


async def _add_service(factory, *, project="p1", name="svc", url=TARGET):
    async with factory() as s:
        now = datetime.now()
        s.add(ServiceRecordRow(
            project=project, group_name="g", name=name,
            repo_url="http://git/x.git", dast_target_url=url,
            created_at=now, updated_at=now,
        ))
        await s.commit()


class _StubEngine:
    engine_name = "nuclei"

    def __init__(self, result: ScanResult):
        self._result = result
        self.calls: list[str] = []

    async def scan(self, target_url, *, service_name, project="default", **_kw):
        self.calls.append(target_url)
        return self._result


def _finding(rule_id="tid", url=f"{TARGET}/x"):
    return FindingInput(
        service_name="svc", engine="nuclei", rule_id=rule_id, severity="HIGH",
        project="p1", file_path=url, message="x", cwe_id="CWE-79",
    )


def _use_engine(monkeypatch, engine):
    monkeypatch.setattr(runner_mod, "_build_dast_engines", lambda: [engine])


async def _count_findings(factory) -> int:
    async with factory() as s:
        return (await s.scalar(select(func.count(FindingRow.id)))) or 0


# ── refusal ──────────────────────────────────────────────────────────


async def test_refused_when_project_disabled(factory, monkeypatch):
    settings.DAST_ENABLED = False
    await _add_service(factory)
    _use_engine(monkeypatch, _StubEngine(ScanResult(status="ok", findings=[])))
    run_id = await run_dast_scan(factory, project="p1", service_name="svc")

    async with factory() as s:
        row = await s.get(DastRunRow, run_id)
    assert row.status == "skipped"
    assert row.skip_reason == "project_disabled"
    assert row.target_url is None
    assert row.findings_total == 0
    assert await _count_findings(factory) == 0


async def test_refused_host_not_allowed(factory, monkeypatch):
    settings.DAST_SCOPE_ALLOWLIST = ["other.host"]
    await _add_service(factory)
    _use_engine(monkeypatch, _StubEngine(ScanResult(status="ok", findings=[])))
    run_id = await run_dast_scan(factory, project="p1", service_name="svc")
    async with factory() as s:
        row = await s.get(DastRunRow, run_id)
    assert row.status == "skipped"
    assert row.skip_reason == "host_not_allowed"


# ── authorized run ───────────────────────────────────────────────────


async def test_completed_persists_findings(factory, monkeypatch):
    await _add_service(factory)
    stub = _StubEngine(ScanResult(
        status="ok",
        findings=[_finding(rule_id="a", url=f"{TARGET}/a"),
                  _finding(rule_id="b", url=f"{TARGET}/b")],
    ))
    _use_engine(monkeypatch, stub)
    run_id = await run_dast_scan(factory, project="p1", service_name="svc")

    assert stub.calls == [TARGET]   # engine hit the authorized target
    async with factory() as s:
        row = await s.get(DastRunRow, run_id)
    assert row.status == "completed"
    assert row.target_url == TARGET
    assert row.findings_total == 2
    assert row.engines[0]["engine"] == "nuclei"
    assert row.engines[0]["status"] == "ok"
    assert row.engines[0]["findings"] == 2
    assert await _count_findings(factory) == 2


async def test_findings_have_no_scan_run_link(factory, monkeypatch):
    """DAST findings persist with scan_run_id=None → last_seen_scan_run_id
    stays None (they don't join the SAST finding_scan_runs table)."""
    await _add_service(factory)
    _use_engine(monkeypatch, _StubEngine(
        ScanResult(status="ok", findings=[_finding()]),
    ))
    await run_dast_scan(factory, project="p1", service_name="svc")
    async with factory() as s:
        f = (await s.scalars(select(FindingRow))).first()
    assert f.last_seen_scan_run_id is None
    assert f.engine == "nuclei"


async def test_engine_error_isolated_run_still_completes(factory, monkeypatch):
    await _add_service(factory)
    _use_engine(monkeypatch, _StubEngine(
        ScanResult(status="engine_error", findings=[], message="boom"),
    ))
    run_id = await run_dast_scan(factory, project="p1", service_name="svc")
    async with factory() as s:
        row = await s.get(DastRunRow, run_id)
    assert row.status == "completed"          # per-engine failure is isolated
    assert row.engines[0]["status"] == "engine_error"
    assert row.findings_total == 0
    assert await _count_findings(factory) == 0


async def test_rerun_dedups_findings(factory, monkeypatch):
    await _add_service(factory)
    _use_engine(monkeypatch, _StubEngine(
        ScanResult(status="ok", findings=[_finding(rule_id="a")]),
    ))
    await run_dast_scan(factory, project="p1", service_name="svc")
    await run_dast_scan(factory, project="p1", service_name="svc")
    # Same finding upserts to one row across two runs (dedup excludes sha).
    assert await _count_findings(factory) == 1
    async with factory() as s:
        runs = (await s.scalars(select(DastRunRow))).all()
    assert len(runs) == 2   # two run records, one finding


class _RaisingEngine:
    engine_name = "zap"

    async def scan(self, *a, **k):
        raise PermissionError("bad binary path")


async def test_one_engine_crash_isolated_others_still_run(factory, monkeypatch):
    """A per-engine crash (e.g. PermissionError on a bad binary) must be
    recorded and NOT abort the run or skip later engines (#7)."""
    await _add_service(factory)
    good = _StubEngine(ScanResult(status="ok", findings=[_finding(rule_id="x")]))
    monkeypatch.setattr(
        runner_mod, "_build_dast_engines", lambda: [_RaisingEngine(), good],
    )
    run_id = await run_dast_scan(factory, project="p1", service_name="svc")

    assert good.calls == [TARGET]   # second engine ran despite the first crashing
    async with factory() as s:
        row = await s.get(DastRunRow, run_id)
    assert row.status == "completed"
    by_engine = {e["engine"]: e["status"] for e in row.engines}
    assert by_engine["zap"] == "engine_error"      # crash recorded
    assert by_engine["nuclei"] == "ok"             # good engine ran
    assert row.findings_total == 1                  # good engine's finding kept


async def test_reconcile_interrupted_dast_runs(factory):
    """A row orphaned 'running' by a crash is reaped to 'interrupted' on boot."""
    from datetime import datetime
    async with factory() as s:
        s.add(DastRunRow(
            project="p1", service_name="svc", target_url="http://t",
            status="running", engines=[], findings_total=0,
            started_at=datetime.now(),
        ))
        await s.commit()
    async with factory() as s:
        n = await runner_mod.reconcile_interrupted_dast_runs(s)
        await s.commit()
    assert n == 1
    async with factory() as s:
        row = (await s.scalars(select(DastRunRow))).first()
    assert row.status == "interrupted"
    assert row.finished_at is not None
    assert row.skip_reason == "interrupted_by_restart"
