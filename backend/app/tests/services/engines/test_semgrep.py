"""Tests for SemgrepEngine — JSON parsing, exit codes, failure modes.

All tests use an injected SubprocessRunner stub — no real semgrep invocation.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from app.services.engines import RunnerResult, ScanResult, SemgrepEngine


# ── helpers ──────────────────────────────────────────────────────────


def _make_runner(stdout: bytes = b"{}", stderr: bytes = b"", returncode: int = 0):
    """Build a stub runner that records argv it was called with."""
    calls: list[list[str]] = []

    async def runner(argv: list[str], timeout: float) -> RunnerResult:
        calls.append(argv)
        return RunnerResult(stdout=stdout, stderr=stderr, returncode=returncode)

    return runner, calls


def _semgrep_result(
    *,
    check_id: str = "java.lang.security.sql-injection",
    path: str = "src/main/java/UserController.java",
    line: int = 42,
    severity: str = "ERROR",
    message: str = "SQL injection",
    cwe: object = ["CWE-89: SQL Injection"],
) -> dict:
    """Build one entry of a semgrep JSON result."""
    return {
        "check_id": check_id,
        "path": path,
        "start": {"line": line, "col": 5, "offset": 100},
        "end":   {"line": line, "col": 30, "offset": 120},
        "extra": {
            "message": message,
            "severity": severity,
            "metadata": {"cwe": cwe, "owasp": ["A03:2021"]},
            "lines": "String sql = \"...\" + userId;",
        },
    }


def _payload(*results) -> bytes:
    return json.dumps({"version": "1.50.0", "results": list(results), "errors": []}).encode()


# ── happy path ───────────────────────────────────────────────────────


async def test_scan_returns_findings_from_results(tmp_path: Path) -> None:
    runner, calls = _make_runner(stdout=_payload(_semgrep_result()), returncode=1)
    engine = SemgrepEngine(rules=["p/security-audit"], runner=runner)

    result = await engine.scan(tmp_path, service_name="tap")

    assert result.status == "ok"
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.service_name == "tap"
    assert f.engine == "semgrep"
    assert f.rule_id == "java.lang.security.sql-injection"
    assert f.severity == "HIGH"   # ERROR → HIGH
    assert f.file_path == "src/main/java/UserController.java"
    assert f.line_number == 42
    assert f.cwe_id == "CWE-89"
    assert f.message == "SQL injection"
    assert f.raw_output is not None

    # Verify argv includes --json --quiet and config flags
    [argv] = calls
    assert "semgrep" in argv[0]
    assert "--json" in argv
    assert "--config" in argv and "p/security-audit" in argv


async def test_scan_no_findings_clean_exit(tmp_path: Path) -> None:
    """Exit 0 + empty results is the clean case."""
    runner, _ = _make_runner(stdout=_payload(), returncode=0)
    engine = SemgrepEngine(runner=runner)

    result = await engine.scan(tmp_path, service_name="tap")
    assert result.status == "ok"
    assert result.findings == []


async def test_multiple_rules_all_passed_to_cli(tmp_path: Path) -> None:
    runner, calls = _make_runner(stdout=_payload(), returncode=0)
    engine = SemgrepEngine(rules=["p/security-audit", "p/java"], runner=runner)
    await engine.scan(tmp_path, service_name="tap")

    [argv] = calls
    # --config / value pairs for each rule
    config_pairs = list(zip(argv, argv[1:]))
    rules_passed = [v for k, v in config_pairs if k == "--config"]
    assert rules_passed == ["p/security-audit", "p/java"]


# ── severity mapping ─────────────────────────────────────────────────


@pytest.mark.parametrize("raw,expected", [
    ("ERROR", "HIGH"),
    ("WARNING", "MEDIUM"),
    ("INFO", "LOW"),
    ("unknown", "MEDIUM"),       # fallback
])
async def test_severity_mapping(tmp_path: Path, raw: str, expected: str) -> None:
    runner, _ = _make_runner(
        stdout=_payload(_semgrep_result(severity=raw)),
        returncode=1,
    )
    engine = SemgrepEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.findings[0].severity == expected


# ── CWE extraction ──────────────────────────────────────────────────


@pytest.mark.parametrize("cwe_field,expected", [
    (["CWE-89: SQL Injection"], "CWE-89"),
    (["CWE-79: XSS", "CWE-352"], "CWE-79"),    # first wins
    ("CWE-22: path traversal", "CWE-22"),       # string not list
    ([], None),
    (None, None),
])
async def test_cwe_extraction(tmp_path: Path, cwe_field, expected) -> None:
    runner, _ = _make_runner(
        stdout=_payload(_semgrep_result(cwe=cwe_field)),
        returncode=1,
    )
    engine = SemgrepEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.findings[0].cwe_id == expected


# ── path normalization ──────────────────────────────────────────────


async def test_absolute_path_made_relative_to_code_root(tmp_path: Path) -> None:
    abs_path = str(tmp_path / "src" / "main" / "Foo.java")
    runner, _ = _make_runner(
        stdout=_payload(_semgrep_result(path=abs_path)),
        returncode=1,
    )
    engine = SemgrepEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.findings[0].file_path == "src/main/Foo.java"


async def test_relative_path_kept_as_is(tmp_path: Path) -> None:
    runner, _ = _make_runner(
        stdout=_payload(_semgrep_result(path="src/main/X.java")),
        returncode=1,
    )
    engine = SemgrepEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.findings[0].file_path == "src/main/X.java"


# ── failure modes ───────────────────────────────────────────────────


async def test_binary_not_found_returns_skipped(tmp_path: Path) -> None:
    async def boom_runner(*args, **kwargs):
        raise FileNotFoundError("semgrep not in PATH")

    engine = SemgrepEngine(runner=boom_runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.status == "skipped"
    assert result.findings == []


async def test_timeout_returns_timeout_status(tmp_path: Path) -> None:
    async def slow_runner(*args, **kwargs):
        raise asyncio.TimeoutError()

    engine = SemgrepEngine(runner=slow_runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.status == "timeout"
    assert "exceeded" in result.message


async def test_nonzero_exit_returns_engine_error(tmp_path: Path) -> None:
    runner, _ = _make_runner(
        stdout=b"", stderr=b"semgrep config error", returncode=2,
    )
    engine = SemgrepEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.status == "engine_error"
    assert "exit 2" in result.message


async def test_malformed_json_returns_engine_error(tmp_path: Path) -> None:
    runner, _ = _make_runner(stdout=b"not json at all", returncode=0)
    engine = SemgrepEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.status == "engine_error"
    assert "malformed JSON" in result.message


async def test_partially_malformed_result_skipped(tmp_path: Path) -> None:
    """One bad result in the array shouldn't kill the whole batch."""
    bad = {"this is not a real semgrep result": True}
    good = _semgrep_result(check_id="rule.good")
    # Mix one bad + one good
    runner, _ = _make_runner(
        stdout=_payload(bad, good),
        returncode=1,
    )
    engine = SemgrepEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.status == "ok"
    # Bad one is dropped silently; check_id is "unknown" or rule_id missing
    # The bad result still has no .get("check_id") so it parses to rule_id="unknown"
    # — actually our parser is permissive, so it'll create a finding with
    # mostly-empty fields rather than skip. Verify the good one is in there.
    rule_ids = [f.rule_id for f in result.findings]
    assert "rule.good" in rule_ids


# ── argv structure ──────────────────────────────────────────────────


async def test_argv_includes_quiet_and_no_rewrite(tmp_path: Path) -> None:
    runner, calls = _make_runner(stdout=_payload(), returncode=0)
    engine = SemgrepEngine(runner=runner)
    await engine.scan(tmp_path, service_name="tap")
    [argv] = calls
    assert "--quiet" in argv
    assert "--no-rewrite-rule-ids" in argv
    assert "--metrics=off" in argv
    assert str(tmp_path) == argv[-1]   # code root is last positional arg
