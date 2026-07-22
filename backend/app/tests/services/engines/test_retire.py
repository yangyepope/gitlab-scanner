"""Tests for RetireEngine — JS dependency CVE scanning + report parsing."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from app.services.engines._base import RunnerResult
from app.services.engines.retire import RetireEngine


# ── helpers ──────────────────────────────────────────────────────────


def _report(*entries: dict) -> dict:
    return {"version": "5.0.0", "data": list(entries)}


def _entry(
    *,
    file: str = "static/js/jquery-1.8.3.min.js",
    component: str = "jquery",
    version: str = "1.8.3",
    severity: str = "medium",
    cve: str | None = "CVE-2012-6708",
    summary: str = "jQuery before 1.9.0 XSS via location.hash",
) -> dict:
    identifiers: dict = {"summary": summary}
    if cve is not None:
        identifiers["CVE"] = [cve]
    return {
        "file": file,
        "results": [
            {
                "component": component,
                "version": version,
                "vulnerabilities": [
                    {"severity": severity, "identifiers": identifiers,
                     "info": ["https://example/advisory"]},
                ],
            }
        ],
    }


def _make_runner(report: dict | None, *, returncode: int = 0):
    """Runner that writes `report` to the --outputpath file.

    Pass report=None to simulate a run that writes no file.
    """
    calls: list[list[str]] = []

    async def runner(argv: list[str], timeout: float) -> RunnerResult:
        calls.append(argv)
        if report is not None:
            idx = argv.index("--outputpath")
            Path(argv[idx + 1]).write_text(json.dumps(report), encoding="utf-8")
        return RunnerResult(stdout=b"", stderr=b"", returncode=returncode)

    return runner, calls


def _js_root(tmp_path: Path) -> Path:
    (tmp_path / "static" / "js").mkdir(parents=True)
    (tmp_path / "static" / "js" / "jquery-1.8.3.min.js").write_text("/*jquery*/\n")
    return tmp_path


# ── happy path ──────────────────────────────────────────────────────


async def test_single_vuln_parsed(tmp_path: Path) -> None:
    root = _js_root(tmp_path)
    runner, calls = _make_runner(_report(_entry()))
    engine = RetireEngine(runner=runner)
    result = await engine.scan(root, service_name="demo")

    assert result.status == "ok"
    [f] = result.findings
    assert f.engine == "retire"
    assert f.rule_id == "jquery@1.8.3"
    assert f.severity == "MEDIUM"
    assert f.cve_id == "CVE-2012-6708"
    assert f.file_path == "static/js/jquery-1.8.3.min.js"
    assert f.cwe_id is None
    assert "jQuery" in (f.message or "")
    # argv shape: writes to a file, not stdout
    assert "--outputpath" in calls[0]
    assert "--outputformat" in calls[0] and "json" in calls[0]


async def test_exit_13_is_ok(tmp_path: Path) -> None:
    root = _js_root(tmp_path)
    runner, _ = _make_runner(_report(_entry()), returncode=13)
    engine = RetireEngine(runner=runner)
    result = await engine.scan(root, service_name="demo")
    assert result.status == "ok"
    assert len(result.findings) == 1


async def test_severity_mapping_and_default(tmp_path: Path) -> None:
    root = _js_root(tmp_path)
    runner, _ = _make_runner(_report(
        _entry(component="a", severity="critical", cve="CVE-1"),
        _entry(component="b", severity="weird", cve="CVE-2"),
    ))
    engine = RetireEngine(runner=runner)
    result = await engine.scan(root, service_name="demo")
    by_rule = {f.rule_id.split("@")[0]: f.severity for f in result.findings}
    assert by_rule["a"] == "CRITICAL"
    assert by_rule["b"] == "MEDIUM"   # unknown → MEDIUM


async def test_vuln_without_cve(tmp_path: Path) -> None:
    root = _js_root(tmp_path)
    runner, _ = _make_runner(_report(_entry(cve=None)))
    engine = RetireEngine(runner=runner)
    result = await engine.scan(root, service_name="demo")
    [f] = result.findings
    assert f.cve_id is None


async def test_absolute_path_normalized(tmp_path: Path) -> None:
    root = _js_root(tmp_path)
    abs_file = str((root / "static/js/jquery-1.8.3.min.js").resolve())
    runner, _ = _make_runner(_report(_entry(file=abs_file)))
    engine = RetireEngine(runner=runner)
    result = await engine.scan(root, service_name="demo")
    [f] = result.findings
    assert f.file_path == "static/js/jquery-1.8.3.min.js"


# ── skip / degradation ──────────────────────────────────────────────


async def test_no_js_skipped(tmp_path: Path) -> None:
    (tmp_path / "Main.java").write_text("class Main {}\n")
    called = False

    async def runner(argv, timeout):
        nonlocal called
        called = True
        return RunnerResult(stdout=b"", stderr=b"", returncode=0)

    engine = RetireEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "skipped"
    assert called is False


async def test_binary_missing_returns_skipped(tmp_path: Path) -> None:
    root = _js_root(tmp_path)

    async def boom(argv, timeout):
        raise FileNotFoundError("retire not on PATH")

    engine = RetireEngine(runner=boom, optional=True)
    result = await engine.scan(root, service_name="demo")
    assert result.status == "skipped"


async def test_timeout(tmp_path: Path) -> None:
    root = _js_root(tmp_path)

    async def slow(argv, timeout):
        raise asyncio.TimeoutError()

    engine = RetireEngine(runner=slow)
    result = await engine.scan(root, service_name="demo")
    assert result.status == "timeout"


async def test_engine_error_on_unexpected_exit(tmp_path: Path) -> None:
    root = _js_root(tmp_path)
    runner, _ = _make_runner(None, returncode=1)   # 1 is neither 0 nor 13
    engine = RetireEngine(runner=runner)
    result = await engine.scan(root, service_name="demo")
    assert result.status == "engine_error"
    assert "exit 1" in result.message


async def test_no_report_file_is_ok_empty(tmp_path: Path) -> None:
    root = _js_root(tmp_path)
    runner, _ = _make_runner(None, returncode=0)   # OK exit, no file written
    engine = RetireEngine(runner=runner)
    result = await engine.scan(root, service_name="demo")
    assert result.status == "ok"
    assert result.findings == []
