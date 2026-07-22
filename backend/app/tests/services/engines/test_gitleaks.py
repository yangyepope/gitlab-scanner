"""Tests for GitleaksEngine — secrets scanning + report parsing."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from app.services.engines._base import RunnerResult
from app.services.engines.gitleaks import GitleaksEngine


# ── helpers ──────────────────────────────────────────────────────────


def _finding(
    *,
    rule_id: str = "aws-access-token",
    description: str = "AWS Access Key",
    file: str = "src/config.js",
    start_line: int = 5,
    secret: str = "AKIAIOSFODNN7EXAMPLE",
) -> dict:
    return {
        "Description": description,
        "RuleID": rule_id,
        "File": file,
        "StartLine": start_line,
        "Secret": secret,
        "Match": f"key = {secret}",
        "Entropy": 3.65,
        "Tags": [],
    }


def _make_runner(report: list | None, *, returncode: int = 0):
    """Runner that writes `report` (a JSON array) to --report-path.

    Pass report=None to simulate a run that writes no file.
    """
    calls: list[list[str]] = []

    async def runner(argv: list[str], timeout: float) -> RunnerResult:
        calls.append(argv)
        if report is not None:
            idx = argv.index("--report-path")
            Path(argv[idx + 1]).write_text(json.dumps(report), encoding="utf-8")
        return RunnerResult(stdout=b"", stderr=b"", returncode=returncode)

    return runner, calls


# ── happy path ──────────────────────────────────────────────────────


async def test_single_finding_parsed(tmp_path: Path) -> None:
    runner, calls = _make_runner([_finding()])
    engine = GitleaksEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")

    assert result.status == "ok"
    [f] = result.findings
    assert f.engine == "gitleaks"
    assert f.rule_id == "aws-access-token"
    assert f.severity == "HIGH"
    assert f.file_path == "src/config.js"
    assert f.line_number == 5
    assert f.cwe_id == "CWE-798"
    assert "AWS" in (f.message or "")
    assert f.raw_output["Secret"] == "AKIAIOSFODNN7EXAMPLE"
    # argv shape: directory mode, exit-code 0 to disambiguate errors
    assert "dir" in calls[0]
    assert "--no-git" in calls[0]
    assert "--exit-code" in calls[0] and "0" in calls[0]


async def test_multiple_findings(tmp_path: Path) -> None:
    runner, _ = _make_runner([
        _finding(rule_id="aws-access-token", file="a.js", start_line=1),
        _finding(rule_id="generic-api-key", file="b.py", start_line=9),
    ])
    engine = GitleaksEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    rules = sorted(f.rule_id for f in result.findings)
    assert rules == ["aws-access-token", "generic-api-key"]
    assert all(f.cwe_id == "CWE-798" for f in result.findings)


async def test_absolute_path_normalized(tmp_path: Path) -> None:
    abs_file = str((tmp_path / "src/config.js").resolve())
    runner, _ = _make_runner([_finding(file=abs_file)])
    engine = GitleaksEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    [f] = result.findings
    assert f.file_path == "src/config.js"


# ── skip / degradation ──────────────────────────────────────────────


async def test_binary_missing_returns_skipped(tmp_path: Path) -> None:
    async def boom(argv, timeout):
        raise FileNotFoundError("gitleaks not on PATH")

    engine = GitleaksEngine(runner=boom, optional=True)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "skipped"


async def test_timeout(tmp_path: Path) -> None:
    async def slow(argv, timeout):
        raise asyncio.TimeoutError()

    engine = GitleaksEngine(runner=slow)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "timeout"


async def test_engine_error_on_nonzero_exit(tmp_path: Path) -> None:
    # With --exit-code 0, a non-zero return is an unambiguous real error.
    runner, _ = _make_runner(None, returncode=1)
    engine = GitleaksEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "engine_error"
    assert "exit 1" in result.message


async def test_no_report_file_is_ok_empty(tmp_path: Path) -> None:
    runner, _ = _make_runner(None, returncode=0)   # OK exit, no file
    engine = GitleaksEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "ok"
    assert result.findings == []


async def test_empty_report_array_is_ok_empty(tmp_path: Path) -> None:
    runner, _ = _make_runner([])   # report written but no leaks
    engine = GitleaksEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "ok"
    assert result.findings == []


# ── corroboration smoke test ──────────────────────────────────────


async def test_finding_carries_cwe_for_corroboration(tmp_path: Path) -> None:
    """Gitleaks must emit CWE-798 so cross-engine corroboration (ADR-0016)
    can group it with Trufflehog secret findings on the same line."""
    runner, _ = _make_runner([_finding()])
    engine = GitleaksEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    [f] = result.findings
    assert f.cwe_id == "CWE-798"
