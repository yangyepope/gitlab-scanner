"""Tests for ZapEngine — containerized DAST + ZAP JSON report parsing."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from app.core.config import settings
from app.services.engines._base import RunnerResult
from app.services.dast.zap import ZapEngine

TARGET = "http://staging.acme.internal"


@pytest.fixture(autouse=True)
def _work_dir(tmp_path, monkeypatch):
    """Point DAST_WORK_DIR at a tmp dir; the stub runner writes the report
    there just like the sibling ZAP container would via the shared volume."""
    monkeypatch.setattr(settings, "DAST_WORK_DIR", str(tmp_path))
    return tmp_path


def _alert(*, pluginid="40018", name="SQL Injection", riskcode="3",
           cweid="89", instances=None):
    return {
        "pluginid": pluginid,
        "name": name,
        "riskcode": riskcode,
        "cweid": cweid,
        "desc": "desc",
        "instances": instances if instances is not None else [
            {"uri": f"{TARGET}/x", "method": "GET", "param": "id"},
        ],
    }


def _report(alerts):
    return {"site": [{"@name": TARGET, "alerts": alerts}]}


def _runner(report: dict | None, *, returncode=0, stderr=b""):
    """Stub docker runner: writes `report` to the -J path under DAST_WORK_DIR."""
    calls: list[list[str]] = []

    async def runner(argv, timeout):
        calls.append(argv)
        if report is not None:
            j = argv.index("-J")
            out = Path(settings.DAST_WORK_DIR) / argv[j + 1]
            out.write_text(json.dumps(report), encoding="utf-8")
        return RunnerResult(stdout=b"", stderr=stderr, returncode=returncode)

    return runner, calls


# ── happy path ──────────────────────────────────────────────────────


async def test_single_alert_instance_parsed():
    runner, calls = _runner(_report([_alert()]))
    engine = ZapEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo", project="p1")

    assert result.status == "ok"
    [f] = result.findings
    assert f.engine == "zap"
    assert f.rule_id == "40018"
    assert f.severity == "HIGH"
    assert f.project == "p1"
    assert f.cwe_id == "CWE-89"
    assert f.file_path == f"{TARGET}/x"
    assert "SQL Injection" in f.message
    assert "param: id" in f.message
    # argv shape: docker run of the ZAP image, baseline script by default
    assert "run" in calls[0] and settings.ZAP_IMAGE in calls[0]
    assert "zap-baseline.py" in calls[0]
    assert "-v" in calls[0]   # shared work volume mounted


async def test_multiple_instances_become_distinct_findings():
    runner, _ = _runner(_report([_alert(instances=[
        {"uri": f"{TARGET}/a", "param": "id"},
        {"uri": f"{TARGET}/b", "param": "q"},
    ])]))
    engine = ZapEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    paths = sorted(f.file_path for f in result.findings)
    assert paths == [f"{TARGET}/a", f"{TARGET}/b"]


async def test_risk_severity_mapping():
    runner, _ = _runner(_report([
        _alert(pluginid="a", riskcode="3"),
        _alert(pluginid="b", riskcode="2"),
        _alert(pluginid="c", riskcode="1"),
        _alert(pluginid="d", riskcode="0"),
    ]))
    engine = ZapEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    by_rule = {f.rule_id: f.severity for f in result.findings}
    assert by_rule == {"a": "HIGH", "b": "MEDIUM", "c": "LOW", "d": "INFO"}


async def test_no_cwe_when_negative_one():
    runner, _ = _runner(_report([_alert(cweid="-1")]))
    engine = ZapEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.findings[0].cwe_id is None


async def test_alert_without_instances_uses_site_uri():
    runner, _ = _runner(_report([_alert(instances=[])]))
    engine = ZapEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    [f] = result.findings
    assert f.file_path == TARGET


async def test_full_mode_uses_full_scan_script():
    runner, calls = _runner(_report([]))
    engine = ZapEngine(runner=runner, mode="full")
    await engine.scan(TARGET, service_name="demo")
    assert "zap-full-scan.py" in calls[0]


async def test_empty_report_ok():
    runner, _ = _runner(_report([]))
    engine = ZapEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "ok"
    assert result.findings == []


async def test_report_removed_after_read(_work_dir):
    runner, _ = _runner(_report([_alert()]))
    engine = ZapEngine(runner=runner)
    await engine.scan(TARGET, service_name="demo")
    # The engine unlinks its report after parsing — work dir left clean.
    assert list(Path(_work_dir).glob("zap-*.json")) == []


# ── failure isolation ───────────────────────────────────────────────


async def test_no_report_nonzero_is_engine_error():
    runner, _ = _runner(None, returncode=2, stderr=b"zap boom")
    engine = ZapEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "engine_error"


async def test_no_report_zero_exit_is_ok_empty():
    runner, _ = _runner(None, returncode=0)
    engine = ZapEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "ok"
    assert result.findings == []


async def test_docker_missing_returns_skipped():
    async def boom(argv, timeout):
        raise FileNotFoundError("docker not found")

    engine = ZapEngine(runner=boom, optional=True)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "skipped"


async def test_timeout():
    async def slow(argv, timeout):
        raise asyncio.TimeoutError()

    engine = ZapEngine(runner=slow)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "timeout"
