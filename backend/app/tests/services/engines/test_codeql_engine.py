"""Tests for CodeQLEngine — SARIF parsing + subprocess orchestration.

All tests use stub subprocess runners + a stub language detector; no real
codeql binary is invoked.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from app.services.engines._base import RunnerResult
from app.services.engines.codeql import CodeQLEngine
from app.services.engines.codeql_database import CodeQLDatabaseBuilder
from app.services.findings import FindingInput


# ── helpers ──────────────────────────────────────────────────────────


def _sarif(results: list[dict], rules: dict[str, dict] | None = None) -> dict:
    """Build a minimal SARIF v2.1.0 payload."""
    rule_list = [{"id": rid, **rmeta} for rid, rmeta in (rules or {}).items()]
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "CodeQL", "rules": rule_list}},
                "results": results,
            }
        ],
    }


def _location(file_path: str, line: int) -> dict:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": file_path},
            "region": {"startLine": line},
        }
    }


def _make_builder(tmp_path: Path):
    """Build a builder + runner that succeeds at `database create`."""
    build_calls: list[list[str]] = []
    analyze_calls: list[list[str]] = []

    async def build_runner(argv: list[str], timeout: float, env: dict | None = None) -> RunnerResult:
        # Builder only invokes `codeql database create`
        build_calls.append(argv)
        # Simulate DB dir creation
        for i, arg in enumerate(argv):
            if arg == "create" and i + 1 < len(argv):
                Path(argv[i + 1]).mkdir(parents=True, exist_ok=True)
        return RunnerResult(stdout=b"", stderr=b"", returncode=0)

    builder = CodeQLDatabaseBuilder(
        cache_dir=tmp_path / "db-cache", runner=build_runner,
    )
    return builder, build_calls, analyze_calls


def _make_analyze_runner(sarif_payload: dict, *, returncode: int = 0):
    """Build a runner that writes `sarif_payload` to the --output= path."""
    calls: list[list[str]] = []

    async def runner(argv: list[str], timeout: float, env: dict | None = None) -> RunnerResult:
        calls.append(argv)
        # Find --output=<path> and write the SARIF there
        for arg in argv:
            if arg.startswith("--output="):
                out_path = Path(arg.split("=", 1)[1])
                out_path.write_text(json.dumps(sarif_payload), encoding="utf-8")
        return RunnerResult(stdout=b"", stderr=b"", returncode=returncode)

    return runner, calls


def _patch_detect(languages: list[str]):
    """Stub `detect_languages` in the codeql module to return given langs.

    Mirrors the real `DetectionResult` shape — `.languages` is a tuple of
    `LanguageStats(language=..., file_count=..., total_bytes=...)`. Earlier
    we used a single `.detected` field, which masked a real bug
    (caught by the smoke test).
    """
    class _Stats:
        def __init__(self, lang: str):
            self.language = lang
            self.file_count = 1
            self.total_bytes = 100

    class _Det:
        def __init__(self, langs):
            self.languages = tuple(_Stats(l) for l in langs)

    return patch(
        "app.services.engines.codeql.detect_languages",
        return_value=_Det(languages),
    )


# ── basic flow ───────────────────────────────────────────────────────


async def test_scan_parses_sarif_into_findings(tmp_path: Path) -> None:
    builder, build_calls, _ = _make_builder(tmp_path)
    sarif = _sarif(
        results=[
            {
                "ruleId": "java/sql-injection",
                "level": "error",
                "message": {"text": "SQL injection sink reached"},
                "locations": [_location("src/X.java", 42)],
            }
        ],
        rules={
            "java/sql-injection": {
                "properties": {
                    "security-severity": "8.8",
                    "tags": ["external/cwe/cwe-89", "security"],
                }
            }
        },
    )
    analyze_runner, analyze_calls = _make_analyze_runner(sarif)

    engine = CodeQLEngine(
        builder=builder,
        languages=["java"],
        runner=analyze_runner,
    )
    result = await engine.scan(tmp_path, service_name="demo")

    assert result.status == "ok"
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.engine == "codeql"
    assert f.rule_id == "java/sql-injection"
    assert f.severity == "HIGH"       # 8.8 → HIGH per cutoff
    assert f.file_path == "src/X.java"
    assert f.line_number == 42
    assert f.cwe_id == "CWE-89"
    assert "SQL injection" in (f.message or "")
    # Builder ran once; analyze ran once.
    assert len(build_calls) == 1
    assert len(analyze_calls) == 1


async def test_scan_skips_when_no_supported_language(tmp_path: Path) -> None:
    builder, _, _ = _make_builder(tmp_path)
    engine = CodeQLEngine(builder=builder, languages=["lua"])  # unsupported
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "skipped"
    assert "supported language" in result.message


async def test_scan_auto_detects_languages_when_none_given(tmp_path: Path) -> None:
    builder, _, _ = _make_builder(tmp_path)
    sarif = _sarif(results=[])
    runner, _ = _make_analyze_runner(sarif)

    engine = CodeQLEngine(builder=builder, runner=runner)
    with _patch_detect(["python", "ruby"]):
        result = await engine.scan(tmp_path, service_name="demo")
    # No findings but engine ran ok across two languages.
    assert result.status == "ok"
    assert result.findings == []


async def test_scan_handles_timeout(tmp_path: Path) -> None:
    builder, _, _ = _make_builder(tmp_path)

    async def slow_runner(argv: list[str], timeout: float, env: dict | None = None) -> RunnerResult:
        raise asyncio.TimeoutError()

    engine = CodeQLEngine(
        builder=builder, languages=["java"], runner=slow_runner,
    )
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "timeout"


async def test_scan_handles_missing_binary_at_analyze(tmp_path: Path) -> None:
    builder, _, _ = _make_builder(tmp_path)

    async def missing_runner(argv: list[str], timeout: float, env: dict | None = None) -> RunnerResult:
        raise FileNotFoundError("codeql not in PATH")

    engine = CodeQLEngine(
        builder=builder, languages=["java"], runner=missing_runner,
        optional=True,
    )
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "skipped"


async def test_scan_propagates_analyze_engine_error(tmp_path: Path) -> None:
    builder, _, _ = _make_builder(tmp_path)
    runner, _ = _make_analyze_runner({"runs": []}, returncode=42)

    engine = CodeQLEngine(builder=builder, languages=["java"], runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "engine_error"
    assert "exit 42" in result.message


# ── multi-language ──────────────────────────────────────────────────


async def test_scan_merges_findings_from_multiple_languages(
    tmp_path: Path,
) -> None:
    builder, _, _ = _make_builder(tmp_path)

    java_sarif = _sarif(results=[{
        "ruleId": "java/r1", "level": "warning",
        "message": {"text": "java finding"},
        "locations": [_location("X.java", 1)],
    }])
    py_sarif = _sarif(results=[{
        "ruleId": "py/r1", "level": "warning",
        "message": {"text": "python finding"},
        "locations": [_location("y.py", 2)],
    }])

    calls = []

    async def runner(argv: list[str], timeout: float, env: dict | None = None) -> RunnerResult:
        calls.append(argv)
        out_path = None
        suite = ""
        for arg in argv:
            if arg.startswith("--output="):
                out_path = Path(arg.split("=", 1)[1])
            elif arg.endswith(".qls"):
                suite = arg
        payload = java_sarif if "java" in suite else py_sarif
        if out_path:
            out_path.write_text(json.dumps(payload), encoding="utf-8")
        return RunnerResult(stdout=b"", stderr=b"", returncode=0)

    engine = CodeQLEngine(
        builder=builder, languages=["java", "python"], runner=runner,
    )
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "ok"
    rule_ids = sorted(f.rule_id for f in result.findings)
    assert rule_ids == ["java/r1", "py/r1"]


# ── SARIF parsing edge cases ────────────────────────────────────────


async def test_severity_scale_critical_high_medium_low(tmp_path: Path) -> None:
    builder, _, _ = _make_builder(tmp_path)
    sarif = _sarif(
        results=[
            {"ruleId": f"r{i}", "level": "warning",
             "message": {"text": "x"},
             "locations": [_location("f", 1)]}
            for i in range(4)
        ],
        rules={
            "r0": {"properties": {"security-severity": "9.5"}},  # critical
            "r1": {"properties": {"security-severity": "7.0"}},  # high
            "r2": {"properties": {"security-severity": "4.0"}},  # medium
            "r3": {"properties": {"security-severity": "1.0"}},  # low
        },
    )
    runner, _ = _make_analyze_runner(sarif)
    engine = CodeQLEngine(builder=builder, languages=["java"], runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    sevs = sorted([(f.rule_id, f.severity) for f in result.findings])
    assert sevs == [
        ("r0", "CRITICAL"),
        ("r1", "HIGH"),
        ("r2", "MEDIUM"),
        ("r3", "LOW"),
    ]


async def test_severity_falls_back_to_sarif_level(tmp_path: Path) -> None:
    builder, _, _ = _make_builder(tmp_path)
    sarif = _sarif(
        results=[
            {"ruleId": "r-err", "level": "error",
             "message": {"text": "x"},
             "locations": [_location("f", 1)]},
            {"ruleId": "r-note", "level": "note",
             "message": {"text": "x"},
             "locations": [_location("f", 1)]},
        ],
        rules={},   # no security-severity → use level
    )
    runner, _ = _make_analyze_runner(sarif)
    engine = CodeQLEngine(builder=builder, languages=["java"], runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    sevs = {f.rule_id: f.severity for f in result.findings}
    assert sevs == {"r-err": "HIGH", "r-note": "LOW"}


async def test_sarif_with_no_locations_still_records_finding(
    tmp_path: Path,
) -> None:
    builder, _, _ = _make_builder(tmp_path)
    sarif = _sarif(results=[{
        "ruleId": "r1", "level": "warning",
        "message": {"text": "no-location"},
        "locations": [],
    }])
    runner, _ = _make_analyze_runner(sarif)
    engine = CodeQLEngine(builder=builder, languages=["java"], runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    [f] = result.findings
    assert f.file_path is None
    assert f.line_number is None


async def test_sarif_malformed_returns_engine_error(tmp_path: Path) -> None:
    builder, _, _ = _make_builder(tmp_path)
    calls = []

    async def bad_runner(argv: list[str], timeout: float, env: dict | None = None) -> RunnerResult:
        calls.append(argv)
        for arg in argv:
            if arg.startswith("--output="):
                Path(arg.split("=", 1)[1]).write_text("{not valid json", encoding="utf-8")
        return RunnerResult(stdout=b"", stderr=b"", returncode=0)

    engine = CodeQLEngine(
        builder=builder, languages=["java"], runner=bad_runner,
    )
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "engine_error"
    assert "SARIF" in result.message


async def test_cwe_extracted_from_tags(tmp_path: Path) -> None:
    builder, _, _ = _make_builder(tmp_path)
    sarif = _sarif(
        results=[{"ruleId": "r1", "level": "warning",
                  "message": {"text": "x"},
                  "locations": [_location("f", 1)]}],
        rules={
            "r1": {"properties": {"tags": [
                "security",
                "external/cwe/cwe-79",
                "external/cwe/cwe-918",
            ]}}
        },
    )
    runner, _ = _make_analyze_runner(sarif)
    engine = CodeQLEngine(builder=builder, languages=["java"], runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    [f] = result.findings
    # First match wins.
    assert f.cwe_id == "CWE-79"


async def test_absolute_paths_normalized_to_relative(tmp_path: Path) -> None:
    builder, _, _ = _make_builder(tmp_path)
    # Use a sub-path of tmp_path so relative_to works
    abs_path = (tmp_path / "src" / "X.java").as_posix()
    sarif = _sarif(results=[{
        "ruleId": "r1", "level": "warning",
        "message": {"text": "x"},
        "locations": [_location(abs_path, 1)],
    }])
    runner, _ = _make_analyze_runner(sarif)
    engine = CodeQLEngine(builder=builder, languages=["java"], runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    [f] = result.findings
    assert f.file_path == "src/X.java"


# ── codeql_ram_args (CODEQL_RAM_MB, FIX/P2) ──────────────────────────


def test_codeql_ram_args_omitted_when_zero(monkeypatch) -> None:
    from app.core.config import settings
    from app.services.engines import codeql_database
    monkeypatch.setattr(settings, "CODEQL_RAM_MB", 0)
    assert codeql_database.codeql_ram_args() == []


def test_codeql_ram_args_present_when_set(monkeypatch) -> None:
    from app.core.config import settings
    from app.services.engines import codeql_database
    monkeypatch.setattr(settings, "CODEQL_RAM_MB", 4096)
    assert codeql_database.codeql_ram_args() == ["--ram=4096"]
