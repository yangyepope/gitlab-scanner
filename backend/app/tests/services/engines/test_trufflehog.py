"""Tests for TrufflehogEngine — JSONL parsing + subprocess orchestration."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from app.services.engines._base import RunnerResult
from app.services.engines.trufflehog import TrufflehogEngine


# ── helpers ──────────────────────────────────────────────────────────


def _finding_json(
    *,
    detector: str = "AWS",
    file_path: str = "src/Config.java",
    line: int = 23,
    verified: bool = False,
    raw_secret: str = "AKIAIOSFODNN7EXAMPLE",
    redacted: str = "AKIA****EXMP",
) -> dict:
    return {
        "SourceMetadata": {
            "Data": {
                "Filesystem": {
                    "file": file_path,
                    "line": line,
                }
            }
        },
        "DetectorName": detector,
        "DetectorType": 2,
        "Verified": verified,
        "Raw": raw_secret,
        "Redacted": redacted,
    }


def _make_runner(*findings: dict, returncode: int = 0):
    """Stub runner that emits one JSON object per line."""
    calls: list[list[str]] = []
    stdout_bytes = b"\n".join(
        json.dumps(f).encode("utf-8") for f in findings
    )

    async def runner(argv: list[str], timeout: float) -> RunnerResult:
        calls.append(argv)
        return RunnerResult(stdout=stdout_bytes, stderr=b"", returncode=returncode)

    return runner, calls


# ── happy path ──────────────────────────────────────────────────────


async def test_single_finding_parsed(tmp_path: Path) -> None:
    runner, calls = _make_runner(_finding_json())
    engine = TrufflehogEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")

    assert result.status == "ok"
    [f] = result.findings
    assert f.engine == "trufflehog"
    assert f.rule_id == "AWS"
    assert f.severity == "HIGH"     # non-verified → HIGH
    assert f.file_path == "src/Config.java"
    assert f.line_number == 23
    assert "AWS credential detected" in (f.message or "")
    assert f.cwe_id == "CWE-798"
    # Raw secret should be preserved per user decision
    assert f.raw_output["Raw"] == "AKIAIOSFODNN7EXAMPLE"
    # Args should match what we expect
    assert "filesystem" in calls[0]
    assert "--json" in calls[0]
    assert "--no-verification" in calls[0]


async def test_verified_finding_is_critical(tmp_path: Path) -> None:
    runner, _ = _make_runner(_finding_json(verified=True))
    engine = TrufflehogEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")

    [f] = result.findings
    assert f.severity == "CRITICAL"
    assert "live-verified" in (f.message or "")


async def test_multiple_findings(tmp_path: Path) -> None:
    runner, _ = _make_runner(
        _finding_json(detector="AWS", file_path="a.java", line=1),
        _finding_json(detector="GithubPAT", file_path="b.go", line=10),
        _finding_json(detector="PrivateKey", file_path="c.key", line=1),
    )
    engine = TrufflehogEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    detectors = sorted(f.rule_id for f in result.findings)
    assert detectors == ["AWS", "GithubPAT", "PrivateKey"]


# ── verify flags ──────────────────────────────────────────────────


async def test_verify_enabled_drops_no_verification_flag(tmp_path: Path) -> None:
    runner, calls = _make_runner()
    engine = TrufflehogEngine(runner=runner, verify=True)
    await engine.scan(tmp_path, service_name="demo")
    assert "--no-verification" not in calls[0]


async def test_only_verified_flag_passed(tmp_path: Path) -> None:
    runner, calls = _make_runner()
    engine = TrufflehogEngine(runner=runner, only_verified=True)
    await engine.scan(tmp_path, service_name="demo")
    assert "--only-verified" in calls[0]


# ── degradation paths ─────────────────────────────────────────────


async def test_binary_missing_returns_skipped(tmp_path: Path) -> None:
    async def boom(argv, timeout):
        raise FileNotFoundError("trufflehog not on PATH")

    engine = TrufflehogEngine(runner=boom, optional=True)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "skipped"


async def test_timeout(tmp_path: Path) -> None:
    async def slow(argv, timeout):
        raise asyncio.TimeoutError()

    engine = TrufflehogEngine(runner=slow)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "timeout"


async def test_engine_error_on_nonzero_exit(tmp_path: Path) -> None:
    runner, _ = _make_runner(returncode=1)
    engine = TrufflehogEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "engine_error"
    assert "exit 1" in result.message


# ── JSONL edge cases ──────────────────────────────────────────────


async def test_blank_lines_and_noise_skipped(tmp_path: Path) -> None:
    """Trufflehog occasionally interleaves diagnostic non-JSON lines."""
    stdout_bytes = b"\n".join([
        b"INFO: starting scan",                         # non-JSON noise
        b"",                                             # blank line
        json.dumps(_finding_json()).encode("utf-8"),     # valid finding
        b"DEBUG: progress 50%",                          # non-JSON noise
    ])

    async def runner(argv, timeout):
        return RunnerResult(stdout=stdout_bytes, stderr=b"", returncode=0)

    engine = TrufflehogEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "ok"
    assert len(result.findings) == 1


async def test_finding_without_file_location(tmp_path: Path) -> None:
    payload = {
        "DetectorName": "EnvVarLeak",
        "Verified": False,
        "SourceMetadata": {"Data": {}},   # no Filesystem.* keys
        "Raw": "secret-value",
    }
    runner, _ = _make_runner(payload)
    engine = TrufflehogEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    [f] = result.findings
    assert f.file_path is None
    assert f.line_number is None
    assert f.rule_id == "EnvVarLeak"


async def test_absolute_path_normalized_to_relative(tmp_path: Path) -> None:
    abs_file = str((tmp_path / "src/Config.java").resolve())
    runner, _ = _make_runner(_finding_json(file_path=abs_file, line=23))
    engine = TrufflehogEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    [f] = result.findings
    assert f.file_path == "src/Config.java"


async def test_no_findings_returns_ok_empty(tmp_path: Path) -> None:
    runner, _ = _make_runner()   # zero findings
    engine = TrufflehogEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "ok"
    assert result.findings == []


# ── corroboration smoke test ──────────────────────────────────────


async def test_finding_carries_cwe_for_corroboration(tmp_path: Path) -> None:
    """Trufflehog must emit CWE-798 so cross-engine corroboration
    (ADR-0016) can group it with Trivy/Semgrep secret findings on
    the same line."""
    runner, _ = _make_runner(_finding_json())
    engine = TrufflehogEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    [f] = result.findings
    assert f.cwe_id == "CWE-798"
