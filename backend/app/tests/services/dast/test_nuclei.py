"""Tests for NucleiEngine — bounded DAST scanner + JSONL parsing."""
from __future__ import annotations

import asyncio
import json

from app.services.engines._base import RunnerResult
from app.services.dast.nuclei import NucleiEngine

TARGET = "http://staging.acme.internal/api"


# ── helpers ──────────────────────────────────────────────────────────


def _record(
    *,
    template_id="CVE-2021-44228",
    name="Apache Log4j RCE",
    severity="critical",
    cwe=None,
    cve=None,
    matched_at="http://staging.acme.internal/api/x",
    matcher=None,
) -> dict:
    classification = {}
    if cwe is not None:
        classification["cwe-id"] = cwe
    if cve is not None:
        classification["cve-id"] = cve
    rec = {
        "template-id": template_id,
        "info": {"name": name, "severity": severity, "classification": classification},
        "type": "http",
        "host": "staging.acme.internal",
        "matched-at": matched_at,
    }
    if matcher:
        rec["matcher-name"] = matcher
    return rec


def _runner(records: list[dict] | None, *, returncode=0, stderr=b""):
    """Runner emitting one JSON object per line (nuclei -jsonl)."""
    calls: list[list[str]] = []

    async def runner(argv, timeout):
        calls.append(argv)
        body = "" if not records else "\n".join(json.dumps(r) for r in records)
        return RunnerResult(stdout=body.encode(), stderr=stderr, returncode=returncode)

    return runner, calls


# ── happy path ──────────────────────────────────────────────────────


async def test_single_finding_parsed():
    runner, calls = _runner([
        _record(cwe=["CWE-502"], cve=["CVE-2021-44228"], matcher="word"),
    ])
    engine = NucleiEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo", project="p1")

    assert result.status == "ok"
    [f] = result.findings
    assert f.engine == "nuclei"
    assert f.rule_id == "CVE-2021-44228"
    assert f.severity == "CRITICAL"
    assert f.project == "p1"
    assert f.cwe_id == "CWE-502"
    assert f.cve_id == "CVE-2021-44228"
    assert f.file_path == "http://staging.acme.internal/api/x"   # matched-at → location
    assert "Apache Log4j RCE" in f.message
    assert f.raw_output["template-id"] == "CVE-2021-44228"
    # argv shape
    assert calls[0][0].endswith("nuclei")
    assert "-jsonl" in calls[0]
    assert "-u" in calls[0] and TARGET in calls[0]
    assert "-severity" in calls[0]   # default severities set


async def test_severity_mapping():
    recs = [
        _record(template_id="a", severity="high"),
        _record(template_id="b", severity="medium"),
        _record(template_id="c", severity="low"),
        _record(template_id="d", severity="info"),
        _record(template_id="e", severity="weird"),   # unknown → LOW
    ]
    runner, _ = _runner(recs)
    engine = NucleiEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    by_rule = {f.rule_id: f.severity for f in result.findings}
    assert by_rule == {
        "a": "HIGH", "b": "MEDIUM", "c": "LOW", "d": "INFO", "e": "LOW",
    }


async def test_missing_classification_ok():
    runner, _ = _runner([_record(template_id="t1")])  # no cwe/cve
    engine = NucleiEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    [f] = result.findings
    assert f.cwe_id is None and f.cve_id is None


async def test_empty_output_is_ok():
    runner, _ = _runner([])
    engine = NucleiEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "ok"
    assert result.findings == []


async def test_garbage_line_skipped_not_fatal():
    async def runner(argv, timeout):
        body = "not json\n" + json.dumps(_record(template_id="ok"))
        return RunnerResult(stdout=body.encode(), stderr=b"", returncode=0)

    engine = NucleiEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "ok"
    assert [f.rule_id for f in result.findings] == ["ok"]


async def test_severity_filter_can_be_disabled():
    runner, calls = _runner([], )
    engine = NucleiEngine(runner=runner, severities="")
    await engine.scan(TARGET, service_name="demo")
    assert "-severity" not in calls[0]


async def test_templates_dir_passed():
    runner, calls = _runner([])
    engine = NucleiEngine(runner=runner, templates_dir="/opt/nuclei-templates")
    await engine.scan(TARGET, service_name="demo")
    assert "-t" in calls[0]
    assert "/opt/nuclei-templates" in calls[0]


# ── failure isolation ───────────────────────────────────────────────


async def test_binary_missing_returns_skipped():
    async def boom(argv, timeout):
        raise FileNotFoundError("nuclei not on PATH")

    engine = NucleiEngine(runner=boom, optional=True)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "skipped"


async def test_timeout():
    async def slow(argv, timeout):
        raise asyncio.TimeoutError()

    engine = NucleiEngine(runner=slow)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "timeout"


async def test_nonzero_exit_is_engine_error():
    runner, _ = _runner(None, returncode=1, stderr=b"boom")
    engine = NucleiEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "engine_error"
    assert "exit 1" in result.message
