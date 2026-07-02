"""Tests for SpotBugsEngine — orchestration + SARIF parsing via codeql._parse_sarif."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from app.services.engines._base import RunnerResult
from app.services.engines.java_build import BuildLayout, JavaBuildRunner
from app.services.engines.spotbugs import SpotBugsEngine


# ── helpers ──────────────────────────────────────────────────────────


def _sarif(results: list[dict], rules: dict[str, dict] | None = None) -> dict:
    rule_list = [{"id": rid, **rmeta} for rid, rmeta in (rules or {}).items()]
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "SpotBugs", "rules": rule_list}},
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


class _FakeBuilder:
    """In-memory build runner — returns whatever BuildLayout we hand it."""

    def __init__(self, layout: BuildLayout | None) -> None:
        self.layout = layout
        self.calls: list[Path] = []

    async def ensure(self, code_root: Path) -> BuildLayout | None:
        self.calls.append(code_root)
        return self.layout


def _make_analyze_runner(sarif_payload: dict, *, returncode: int = 0):
    """Runner that writes `sarif_payload` to the path after `-sarif=`."""
    calls: list[list[str]] = []

    async def runner(argv: list[str], timeout: float) -> RunnerResult:
        calls.append(argv)
        for arg in argv:
            if arg.startswith("-sarif="):
                Path(arg.split("=", 1)[1]).write_text(
                    json.dumps(sarif_payload), encoding="utf-8"
                )
        return RunnerResult(stdout=b"", stderr=b"", returncode=returncode)

    return runner, calls


# ── happy path ──────────────────────────────────────────────────────


async def test_basic_sarif_parsed(tmp_path: Path) -> None:
    classes_dir = tmp_path / "target/classes"
    classes_dir.mkdir(parents=True)
    builder = _FakeBuilder(BuildLayout(classes_dir=classes_dir, tool="maven"))

    sarif = _sarif(
        results=[
            {
                "ruleId": "SQL_INJECTION_HIBERNATE",
                "level": "error",
                "message": {"text": "Possible SQL Injection"},
                "locations": [_location("src/main/java/U.java", 42)],
            },
        ],
        rules={
            "SQL_INJECTION_HIBERNATE": {
                "properties": {
                    "security-severity": "7.5",
                    "tags": ["external/cwe/cwe-89"],
                }
            }
        },
    )
    analyze_runner, calls = _make_analyze_runner(sarif)

    engine = SpotBugsEngine(build_runner=builder, runner=analyze_runner)
    result = await engine.scan(tmp_path, service_name="demo")

    assert result.status == "ok"
    [f] = result.findings
    assert f.engine == "spotbugs"
    assert f.rule_id == "SQL_INJECTION_HIBERNATE"
    assert f.severity == "HIGH"        # 7.5 → HIGH per cutoff
    assert f.cwe_id == "CWE-89"
    assert f.line_number == 42
    # CLI should have been invoked once with the classes_dir as the last arg.
    assert len(calls) == 1
    assert calls[0][-1] == str(classes_dir)


async def test_findsecbugs_plugin_args_present(tmp_path: Path) -> None:
    classes_dir = tmp_path / "target/classes"
    classes_dir.mkdir(parents=True)
    builder = _FakeBuilder(BuildLayout(classes_dir=classes_dir, tool="maven"))

    runner, calls = _make_analyze_runner(_sarif([]))
    engine = SpotBugsEngine(
        build_runner=builder, runner=runner,
        plugin_jar="/opt/findsecbugs-plugin.jar",
    )
    await engine.scan(tmp_path, service_name="demo")
    # Plugin path is passed via -pluginList
    assert "-pluginList" in calls[0]
    idx = calls[0].index("-pluginList")
    assert calls[0][idx + 1] == "/opt/findsecbugs-plugin.jar"


async def test_no_plugin_when_jar_path_empty(tmp_path: Path) -> None:
    classes_dir = tmp_path / "target/classes"
    classes_dir.mkdir(parents=True)
    builder = _FakeBuilder(BuildLayout(classes_dir=classes_dir, tool="maven"))

    runner, calls = _make_analyze_runner(_sarif([]))
    engine = SpotBugsEngine(
        build_runner=builder, runner=runner, plugin_jar="",
    )
    await engine.scan(tmp_path, service_name="demo")
    assert "-pluginList" not in calls[0]


# ── degradation paths ──────────────────────────────────────────────


async def test_skipped_when_no_java_project(tmp_path: Path) -> None:
    builder = _FakeBuilder(None)   # nothing to build
    runner, calls = _make_analyze_runner(_sarif([]))
    engine = SpotBugsEngine(build_runner=builder, runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "skipped"
    assert calls == []   # SpotBugs CLI never invoked


async def test_skipped_when_binary_missing(tmp_path: Path) -> None:
    classes_dir = tmp_path / "target/classes"
    classes_dir.mkdir(parents=True)
    builder = _FakeBuilder(BuildLayout(classes_dir=classes_dir, tool="maven"))

    async def missing(argv, timeout):
        raise FileNotFoundError("spotbugs not on PATH")

    engine = SpotBugsEngine(
        build_runner=builder, runner=missing, optional=True,
    )
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "skipped"


async def test_timeout(tmp_path: Path) -> None:
    classes_dir = tmp_path / "target/classes"
    classes_dir.mkdir(parents=True)
    builder = _FakeBuilder(BuildLayout(classes_dir=classes_dir, tool="maven"))

    async def slow(argv, timeout):
        raise asyncio.TimeoutError()

    engine = SpotBugsEngine(build_runner=builder, runner=slow)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "timeout"


async def test_engine_error_on_nonzero_exit(tmp_path: Path) -> None:
    classes_dir = tmp_path / "target/classes"
    classes_dir.mkdir(parents=True)
    builder = _FakeBuilder(BuildLayout(classes_dir=classes_dir, tool="maven"))
    runner, _ = _make_analyze_runner(_sarif([]), returncode=2)

    engine = SpotBugsEngine(build_runner=builder, runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "engine_error"
    assert "exit 2" in result.message


async def test_engine_error_on_malformed_sarif(tmp_path: Path) -> None:
    classes_dir = tmp_path / "target/classes"
    classes_dir.mkdir(parents=True)
    builder = _FakeBuilder(BuildLayout(classes_dir=classes_dir, tool="maven"))

    async def bad(argv, timeout):
        for arg in argv:
            if arg.startswith("-sarif="):
                Path(arg.split("=", 1)[1]).write_text(
                    "{ not valid json", encoding="utf-8"
                )
        return RunnerResult(stdout=b"", stderr=b"", returncode=0)

    engine = SpotBugsEngine(build_runner=builder, runner=bad)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "engine_error"
    assert "SARIF" in result.message


# ── severity mapping reuse (smoke test, full coverage lives in test_codeql_engine) ──


async def test_severity_level_fallback_when_no_security_severity(tmp_path: Path) -> None:
    classes_dir = tmp_path / "target/classes"
    classes_dir.mkdir(parents=True)
    builder = _FakeBuilder(BuildLayout(classes_dir=classes_dir, tool="maven"))

    sarif = _sarif(
        results=[
            {"ruleId": "DM_DEFAULT_ENCODING", "level": "warning",
             "message": {"text": "uses default encoding"},
             "locations": [_location("X.java", 5)]},
        ],
        rules={},   # no security-severity → use SARIF level
    )
    runner, _ = _make_analyze_runner(sarif)
    engine = SpotBugsEngine(build_runner=builder, runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    [f] = result.findings
    assert f.severity == "MEDIUM"
