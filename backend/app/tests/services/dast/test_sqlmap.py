"""Tests for SqlmapEngine — SQL-injection DAST + results CSV parsing."""
from __future__ import annotations

import asyncio
from pathlib import Path

from app.services.engines._base import RunnerResult
from app.services.dast.sqlmap import SqlmapEngine

TARGET = "http://staging.acme.internal/item?id=1"

_HEADER = "Target URL,Place,Parameter,Technique(s),Note(s)"


def _runner(csv_rows: list[str] | None, *, returncode=0, stderr=b""):
    """Stub runner: writes a results CSV to the --results-file path."""
    calls: list[list[str]] = []

    async def runner(argv, timeout):
        calls.append(argv)
        if csv_rows is not None:
            i = argv.index("--results-file")
            out = Path(argv[i + 1])
            out.write_text("\n".join([_HEADER, *csv_rows]) + "\n", encoding="utf-8")
        return RunnerResult(stdout=b"", stderr=stderr, returncode=returncode)

    return runner, calls


# ── happy path ──────────────────────────────────────────────────────


async def test_single_injection_parsed():
    runner, calls = _runner([
        "http://staging.acme.internal/item?id=1,GET,id,BEST,",
    ])
    engine = SqlmapEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo", project="p1")

    assert result.status == "ok"
    [f] = result.findings
    assert f.engine == "sqlmap"
    assert f.rule_id == "sqli"
    assert f.severity == "CRITICAL"
    assert f.cwe_id == "CWE-89"
    assert f.project == "p1"
    assert f.file_path == "http://staging.acme.internal/item?id=1"
    assert "SQL injection" in f.message
    assert "id" in f.message
    # argv shape
    assert calls[0][0].endswith("sqlmap")
    assert "--batch" in calls[0]
    assert any(a.startswith("--crawl=") for a in calls[0])
    assert "-u" in calls[0] and TARGET in calls[0]


async def test_multiple_injections():
    runner, _ = _runner([
        "http://t/a?id=1,GET,id,BEST,",
        "http://t/b,POST,name,UNION,",
    ])
    engine = SqlmapEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    assert len(result.findings) == 2
    assert all(f.cwe_id == "CWE-89" for f in result.findings)
    msgs = " ".join(f.message for f in result.findings)
    assert "id" in msgs and "name" in msgs


async def test_crawl_level_risk_argv():
    runner, calls = _runner([])
    engine = SqlmapEngine(runner=runner, crawl_depth=3, level=4, risk=2)
    await engine.scan(TARGET, service_name="demo")
    assert "--crawl=3" in calls[0]
    assert "--level=4" in calls[0]
    assert "--risk=2" in calls[0]


async def test_crawl_zero_clamped_to_one():
    # crawl=0 → sqlmap never writes the results file → confirmed injections
    # silently lost. Engine must clamp to >=1 so the file is always produced.
    runner, calls = _runner([])
    engine = SqlmapEngine(runner=runner, crawl_depth=0)
    await engine.scan(TARGET, service_name="demo")
    assert "--crawl=1" in calls[0]
    assert "--crawl=0" not in calls[0]


async def test_empty_results_ok():
    runner, _ = _runner([])   # header only, no injection rows
    engine = SqlmapEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "ok"
    assert result.findings == []


# ── failure isolation ───────────────────────────────────────────────


async def test_no_results_nonzero_is_engine_error():
    runner, _ = _runner(None, returncode=1, stderr=b"boom")
    engine = SqlmapEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "engine_error"
    assert "exit 1" in result.message


async def test_no_results_zero_exit_is_ok_empty():
    runner, _ = _runner(None, returncode=0)
    engine = SqlmapEngine(runner=runner)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "ok"
    assert result.findings == []


async def test_binary_missing_returns_skipped():
    async def boom(argv, timeout):
        raise FileNotFoundError("sqlmap not on PATH")

    engine = SqlmapEngine(runner=boom, optional=True)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "skipped"


async def test_timeout():
    async def slow(argv, timeout):
        raise asyncio.TimeoutError()

    engine = SqlmapEngine(runner=slow)
    result = await engine.scan(TARGET, service_name="demo")
    assert result.status == "timeout"
