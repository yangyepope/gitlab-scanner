"""Tests for BanditEngine — JSON parsing + subprocess orchestration."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from app.services.engines._base import RunnerResult
from app.services.engines.bandit import BanditEngine


# ── helpers ──────────────────────────────────────────────────────────


def _result_json(
    *,
    filename: str = "app/os_cmd.py",
    test_id: str = "B605",
    severity: str = "HIGH",
    cwe_id: int | None = 78,
    line: int = 3,
    text: str = "Starting a process with a shell.",
) -> dict:
    entry: dict = {
        "filename": filename,
        "test_id": test_id,
        "test_name": "start_process_with_a_shell",
        "issue_severity": severity,
        "issue_confidence": "HIGH",
        "issue_text": text,
        "line_number": line,
    }
    if cwe_id is not None:
        entry["issue_cwe"] = {"id": cwe_id, "link": f"https://cwe.mitre.org/{cwe_id}"}
    return entry


def _make_runner(*results: dict, returncode: int | None = None):
    """Stub runner emitting a bandit JSON document. Default rc = 1 when
    there are results (bandit's convention), else 0."""
    calls: list[list[str]] = []
    payload = {"results": list(results), "errors": []}
    stdout_bytes = json.dumps(payload).encode("utf-8")
    rc = returncode if returncode is not None else (1 if results else 0)

    async def runner(argv: list[str], timeout: float) -> RunnerResult:
        calls.append(argv)
        return RunnerResult(stdout=stdout_bytes, stderr=b"", returncode=rc)

    return runner, calls


def _py_root(tmp_path: Path) -> Path:
    """Create a code root with at least one .py file so the guard passes."""
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "os_cmd.py").write_text("import os\n")
    return tmp_path


# ── happy path ──────────────────────────────────────────────────────


async def test_single_finding_parsed(tmp_path: Path) -> None:
    root = _py_root(tmp_path)
    runner, calls = _make_runner(_result_json())
    engine = BanditEngine(runner=runner)
    result = await engine.scan(root, service_name="demo")

    assert result.status == "ok"
    [f] = result.findings
    assert f.engine == "bandit"
    assert f.rule_id == "B605"
    assert f.severity == "HIGH"
    assert f.file_path == "app/os_cmd.py"
    assert f.line_number == 3
    assert f.cwe_id == "CWE-78"
    assert "shell" in (f.message or "")
    # argv shape
    assert "-r" in calls[0]
    assert "-f" in calls[0] and "json" in calls[0]


async def test_issues_found_exit_1_is_ok(tmp_path: Path) -> None:
    root = _py_root(tmp_path)
    runner, _ = _make_runner(_result_json(), returncode=1)
    engine = BanditEngine(runner=runner)
    result = await engine.scan(root, service_name="demo")
    assert result.status == "ok"
    assert len(result.findings) == 1


async def test_severity_defaults_to_medium_when_unknown(tmp_path: Path) -> None:
    root = _py_root(tmp_path)
    runner, _ = _make_runner(_result_json(severity="WEIRD"))
    engine = BanditEngine(runner=runner)
    result = await engine.scan(root, service_name="demo")
    [f] = result.findings
    assert f.severity == "MEDIUM"


async def test_missing_cwe_is_none(tmp_path: Path) -> None:
    root = _py_root(tmp_path)
    runner, _ = _make_runner(_result_json(cwe_id=None))
    engine = BanditEngine(runner=runner)
    result = await engine.scan(root, service_name="demo")
    [f] = result.findings
    assert f.cwe_id is None


async def test_absolute_path_normalized(tmp_path: Path) -> None:
    root = _py_root(tmp_path)
    abs_file = str((root / "app/os_cmd.py").resolve())
    runner, _ = _make_runner(_result_json(filename=abs_file))
    engine = BanditEngine(runner=runner)
    result = await engine.scan(root, service_name="demo")
    [f] = result.findings
    assert f.file_path == "app/os_cmd.py"


# ── skip / degradation ──────────────────────────────────────────────


async def test_no_python_files_skipped(tmp_path: Path) -> None:
    (tmp_path / "Main.java").write_text("class Main {}\n")
    # Runner should never be called — guard short-circuits.
    called = False

    async def runner(argv, timeout):
        nonlocal called
        called = True
        return RunnerResult(stdout=b"{}", stderr=b"", returncode=0)

    engine = BanditEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "skipped"
    assert called is False


async def test_binary_missing_returns_skipped(tmp_path: Path) -> None:
    root = _py_root(tmp_path)

    async def boom(argv, timeout):
        raise FileNotFoundError("bandit not on PATH")

    engine = BanditEngine(runner=boom, optional=True)
    result = await engine.scan(root, service_name="demo")
    assert result.status == "skipped"


async def test_timeout(tmp_path: Path) -> None:
    root = _py_root(tmp_path)

    async def slow(argv, timeout):
        raise asyncio.TimeoutError()

    engine = BanditEngine(runner=slow)
    result = await engine.scan(root, service_name="demo")
    assert result.status == "timeout"


async def test_engine_error_on_unexpected_exit(tmp_path: Path) -> None:
    root = _py_root(tmp_path)
    runner, _ = _make_runner(returncode=2)   # 2 = config/usage error
    engine = BanditEngine(runner=runner)
    result = await engine.scan(root, service_name="demo")
    assert result.status == "engine_error"
    assert "exit 2" in result.message


async def test_no_findings_returns_ok_empty(tmp_path: Path) -> None:
    root = _py_root(tmp_path)
    runner, _ = _make_runner()   # zero results, rc 0
    engine = BanditEngine(runner=runner)
    result = await engine.scan(root, service_name="demo")
    assert result.status == "ok"
    assert result.findings == []
