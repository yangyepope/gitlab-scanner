"""Tests for DependencyCheckEngine — CVE scanner orchestration + SARIF parsing."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from app.services.engines._base import RunnerResult
from app.services.engines.dependency_check import DependencyCheckEngine


# ── helpers ──────────────────────────────────────────────────────────


def _sarif(results: list[dict], rules: dict[str, dict] | None = None) -> dict:
    rule_list = [{"id": rid, **rmeta} for rid, rmeta in (rules or {}).items()]
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Dependency-Check",
                                    "rules": rule_list}},
                "results": results,
            }
        ],
    }


def _location(file_path: str, line: int = 1) -> dict:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": file_path},
            "region": {"startLine": line},
        }
    }


def _make_runner(sarif_payload: dict | None, *, returncode: int = 0):
    """Runner that writes `sarif_payload` into the --out directory.

    Pass sarif_payload=None to simulate a 0-finding run where DC
    writes NO file (one of its valid success modes).
    """
    calls: list[list[str]] = []

    async def runner(argv: list[str], timeout: float, env: dict | None = None) -> RunnerResult:
        calls.append(argv)
        if sarif_payload is not None:
            # Find --out <dir> in argv and write the canonical filename
            try:
                idx = argv.index("--out")
                out_dir = Path(argv[idx + 1])
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / "dependency-check-report.sarif").write_text(
                    json.dumps(sarif_payload), encoding="utf-8"
                )
            except ValueError:
                pass
        return RunnerResult(stdout=b"", stderr=b"", returncode=returncode)

    return runner, calls


def _write(root: Path, rel: str, content: str = "") -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


# ── manifest detection guard ────────────────────────────────────────


async def test_skips_when_no_manifest(tmp_path: Path) -> None:
    """Without a dependency file (pom.xml, package.json, etc.) DC would
    produce zero findings anyway — skip to save the NVD sync wall-time."""
    _write(tmp_path, "src/main.py", "print('hello')")   # source only, no manifest

    runner, calls = _make_runner(None)
    engine = DependencyCheckEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")

    assert result.status == "skipped"
    assert "manifest" in result.message
    assert calls == []   # DC CLI never invoked


@pytest.mark.parametrize("manifest", [
    "pom.xml",
    "package.json",
    "package-lock.json",
    "requirements.txt",
    "go.mod",
    "Gemfile.lock",
    "Cargo.toml",
    "composer.json",
])
async def test_detects_manifest_and_runs(tmp_path: Path, manifest: str) -> None:
    _write(tmp_path, manifest, "")
    runner, calls = _make_runner(_sarif([]))

    engine = DependencyCheckEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "ok"
    assert len(calls) == 1


async def test_detects_manifest_in_subdirectory(tmp_path: Path) -> None:
    """Monorepo case: pom.xml deep in the tree."""
    _write(tmp_path, "service-a/backend/pom.xml", "")
    runner, calls = _make_runner(_sarif([]))

    engine = DependencyCheckEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "ok"
    assert len(calls) == 1


# ── happy path ─────────────────────────────────────────────────────


async def test_parses_cve_finding(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "")
    sarif = _sarif(
        results=[
            {
                "ruleId": "CVE-2021-44228",
                "level": "error",
                "message": {"text": "Log4Shell — Apache Log4j2 RCE"},
                "locations": [_location("pom.xml", 1)],
            }
        ],
        rules={
            "CVE-2021-44228": {
                "properties": {
                    "security-severity": "10.0",
                    "tags": ["external/cwe/cwe-502"],
                }
            }
        },
    )
    runner, _ = _make_runner(sarif)
    engine = DependencyCheckEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")

    assert result.status == "ok"
    [f] = result.findings
    assert f.engine == "dependency_check"
    assert f.rule_id == "CVE-2021-44228"
    assert f.severity == "CRITICAL"   # 10.0 → CRITICAL
    assert f.cwe_id == "CWE-502"
    assert "Log4Shell" in (f.message or "")


# ── arg construction ──────────────────────────────────────────────


async def test_nvd_api_key_passed_when_set(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "")
    runner, calls = _make_runner(_sarif([]))
    engine = DependencyCheckEngine(
        runner=runner, nvd_api_key="aaa-bbb-ccc",
    )
    await engine.scan(tmp_path, service_name="demo")

    argv = calls[0]
    assert "--nvdApiKey" in argv
    assert argv[argv.index("--nvdApiKey") + 1] == "aaa-bbb-ccc"


async def test_nvd_api_key_omitted_when_empty(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "")
    runner, calls = _make_runner(_sarif([]))
    engine = DependencyCheckEngine(runner=runner, nvd_api_key=None)
    await engine.scan(tmp_path, service_name="demo")
    assert "--nvdApiKey" not in calls[0]


async def test_data_dir_passed(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "")
    runner, calls = _make_runner(_sarif([]))
    engine = DependencyCheckEngine(
        runner=runner, data_dir="/custom/nvd-cache",
    )
    await engine.scan(tmp_path, service_name="demo")
    argv = calls[0]
    assert "--data" in argv
    assert argv[argv.index("--data") + 1] == "/custom/nvd-cache"


async def test_scan_path_passed(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "")
    runner, calls = _make_runner(_sarif([]))
    engine = DependencyCheckEngine(runner=runner)
    await engine.scan(tmp_path, service_name="demo")
    argv = calls[0]
    assert "--scan" in argv
    assert argv[argv.index("--scan") + 1] == str(tmp_path)


# ── degradation paths ─────────────────────────────────────────────


async def test_no_sarif_file_is_ok_zero_findings(tmp_path: Path) -> None:
    """DC sometimes returns success without writing a SARIF (0 findings)."""
    _write(tmp_path, "pom.xml", "")
    runner, _ = _make_runner(None)   # don't write any SARIF
    engine = DependencyCheckEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "ok"
    assert result.findings == []


async def test_timeout(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "")

    async def slow(argv, timeout, env=None):
        raise asyncio.TimeoutError()

    engine = DependencyCheckEngine(runner=slow)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "timeout"


async def test_binary_missing(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "")

    async def boom(argv, timeout, env=None):
        raise FileNotFoundError("dependency-check not on PATH")

    engine = DependencyCheckEngine(runner=boom, optional=True)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "skipped"


async def test_engine_error_on_nonzero_exit(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "")
    runner, _ = _make_runner(_sarif([]), returncode=2)
    engine = DependencyCheckEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "engine_error"


async def test_engine_error_on_malformed_sarif(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "")
    calls: list[list[str]] = []

    async def bad(argv, timeout, env=None):
        calls.append(argv)
        idx = argv.index("--out")
        out_dir = Path(argv[idx + 1])
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "dependency-check-report.sarif").write_text(
            "{ not valid json", encoding="utf-8"
        )
        return RunnerResult(stdout=b"", stderr=b"", returncode=0)

    engine = DependencyCheckEngine(runner=bad)
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "engine_error"
    assert "SARIF" in result.message
