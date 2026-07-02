"""Tests for TrivyEngine — JSON parsing, exit codes, failure modes.

All tests use an injected SubprocessRunner stub — no real trivy invocation.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from app.services.engines import RunnerResult, ScanResult, TrivyEngine


# ── helpers ──────────────────────────────────────────────────────────


def _make_runner(stdout: bytes = b"{}", stderr: bytes = b"", returncode: int = 0):
    """Build a stub runner that records argv it was called with."""
    calls: list[list[str]] = []

    async def runner(argv: list[str], timeout: float) -> RunnerResult:
        calls.append(argv)
        return RunnerResult(stdout=stdout, stderr=stderr, returncode=returncode)

    return runner, calls


def _vuln(
    *,
    cve_id: str = "CVE-2024-1234",
    pkg: str = "log4j",
    installed: str = "2.14.0",
    fixed: str = "2.17.1",
    severity: str = "CRITICAL",
    title: str = "Log4Shell",
    cwes: list[str] | None = None,
) -> dict:
    return {
        "VulnerabilityID": cve_id,
        "PkgName": pkg,
        "InstalledVersion": installed,
        "FixedVersion": fixed,
        "Severity": severity,
        "Title": title,
        "CweIDs": cwes or ["CWE-502"],
    }


def _misconfig(
    *,
    rule_id: str = "AVD-DS-0002",
    title: str = "Running as root",
    severity: str = "MEDIUM",
    line: int = 5,
) -> dict:
    return {
        "ID": rule_id,
        "Title": title,
        "Description": "Container is running as root",
        "Severity": severity,
        "CauseMetadata": {"StartLine": line, "EndLine": line},
    }


def _secret(
    *,
    rule_id: str = "aws-access-key-id",
    title: str = "AWS Access Key",
    severity: str = "CRITICAL",
    line: int = 12,
) -> dict:
    return {
        "RuleID": rule_id,
        "Title": title,
        "Category": "AWS",
        "Severity": severity,
        "StartLine": line,
    }


def _payload(*results) -> bytes:
    return json.dumps({"Results": list(results)}).encode()


def _result_block(target: str, **kinds) -> dict:
    return {"Target": target, **kinds}


# ── happy path ───────────────────────────────────────────────────────


async def test_scan_returns_findings_from_vulnerabilities(tmp_path: Path) -> None:
    runner, calls = _make_runner(
        stdout=_payload(_result_block(
            "pom.xml",
            Vulnerabilities=[_vuln(), _vuln(cve_id="CVE-2023-9999", pkg="jackson")],
        )),
        returncode=1,
    )
    engine = TrivyEngine(runner=runner, scanners=["vuln"])
    result = await engine.scan(tmp_path, service_name="tap")

    assert result.status == "ok"
    assert len(result.findings) == 2
    f1, f2 = result.findings
    assert f1.engine == "trivy"
    assert f1.rule_id == "trivy/vuln/CVE-2024-1234"
    assert f1.severity == "CRITICAL"
    assert f1.cve_id == "CVE-2024-1234"
    assert f1.cwe_id == "CWE-502"
    assert f1.file_path == "pom.xml"
    assert "Log4Shell" in f1.message
    assert "2.17.1" in f1.message    # fixed version mentioned

    [argv] = calls
    assert "trivy" in argv[0]
    assert "fs" in argv
    assert "--format" in argv and "json" in argv
    assert "--scanners" in argv and "vuln" in argv


async def test_scan_returns_findings_from_misconfigs(tmp_path: Path) -> None:
    runner, _ = _make_runner(
        stdout=_payload(_result_block(
            "Dockerfile",
            Misconfigurations=[_misconfig()],
        )),
        returncode=1,
    )
    engine = TrivyEngine(runner=runner, scanners=["misconfig"])
    result = await engine.scan(tmp_path, service_name="tap")

    [f] = result.findings
    assert f.rule_id == "trivy/misconfig/AVD-DS-0002"
    assert f.file_path == "Dockerfile"
    assert f.line_number == 5
    assert "Running as root" in f.message
    assert f.severity == "MEDIUM"


async def test_scan_returns_findings_from_secrets(tmp_path: Path) -> None:
    runner, _ = _make_runner(
        stdout=_payload(_result_block(
            "config.properties",
            Secrets=[_secret()],
        )),
        returncode=1,
    )
    engine = TrivyEngine(runner=runner, scanners=["secret"])
    result = await engine.scan(tmp_path, service_name="tap")

    [f] = result.findings
    assert f.rule_id == "trivy/secret/aws-access-key-id"
    assert f.file_path == "config.properties"
    assert f.line_number == 12
    assert f.severity == "CRITICAL"
    assert f.cwe_id == "CWE-798"   # Trivy secrets → hardcoded creds CWE


async def test_scan_mixes_all_three_finding_kinds(tmp_path: Path) -> None:
    runner, _ = _make_runner(
        stdout=_payload(
            _result_block("pom.xml", Vulnerabilities=[_vuln()]),
            _result_block("Dockerfile", Misconfigurations=[_misconfig()]),
            _result_block("config.yml", Secrets=[_secret()]),
        ),
        returncode=1,
    )
    engine = TrivyEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="tap")

    assert result.status == "ok"
    rule_prefixes = sorted(f.rule_id.split("/", 2)[1] for f in result.findings)
    assert rule_prefixes == ["misconfig", "secret", "vuln"]


async def test_scan_no_findings_clean_exit(tmp_path: Path) -> None:
    runner, _ = _make_runner(stdout=_payload(), returncode=0)
    engine = TrivyEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.status == "ok"
    assert result.findings == []


# ── severity mapping ────────────────────────────────────────────────


@pytest.mark.parametrize("raw,expected", [
    ("CRITICAL", "CRITICAL"),
    ("HIGH", "HIGH"),
    ("MEDIUM", "MEDIUM"),
    ("LOW", "LOW"),
    ("UNKNOWN", "LOW"),
    ("nonsense", "MEDIUM"),
])
async def test_vuln_severity_mapping(tmp_path: Path, raw: str, expected: str) -> None:
    runner, _ = _make_runner(
        stdout=_payload(_result_block("pom.xml", Vulnerabilities=[_vuln(severity=raw)])),
        returncode=1,
    )
    engine = TrivyEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.findings[0].severity == expected


# ── argv structure ──────────────────────────────────────────────────


async def test_argv_includes_default_severity(tmp_path: Path) -> None:
    runner, calls = _make_runner(stdout=_payload(), returncode=0)
    engine = TrivyEngine(runner=runner, severity=["HIGH", "CRITICAL"])
    await engine.scan(tmp_path, service_name="tap")
    [argv] = calls
    assert "--severity" in argv
    sev_index = argv.index("--severity")
    assert argv[sev_index + 1] == "HIGH,CRITICAL"


async def test_argv_includes_all_default_scanners(tmp_path: Path) -> None:
    runner, calls = _make_runner(stdout=_payload(), returncode=0)
    engine = TrivyEngine(runner=runner)   # default: vuln/misconfig/secret
    await engine.scan(tmp_path, service_name="tap")
    [argv] = calls
    sc_index = argv.index("--scanners")
    assert argv[sc_index + 1] == "vuln,misconfig,secret"


async def test_argv_path_is_last(tmp_path: Path) -> None:
    runner, calls = _make_runner(stdout=_payload(), returncode=0)
    engine = TrivyEngine(runner=runner)
    await engine.scan(tmp_path, service_name="tap")
    [argv] = calls
    assert str(tmp_path) == argv[-1]


# ── failure modes ───────────────────────────────────────────────────


async def test_binary_not_found_returns_skipped(tmp_path: Path) -> None:
    async def boom_runner(*args, **kwargs):
        raise FileNotFoundError("trivy not in PATH")

    engine = TrivyEngine(runner=boom_runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.status == "skipped"
    assert result.findings == []


async def test_timeout_returns_timeout_status(tmp_path: Path) -> None:
    async def slow_runner(*args, **kwargs):
        raise asyncio.TimeoutError()

    engine = TrivyEngine(runner=slow_runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.status == "timeout"
    assert "exceeded" in result.message


async def test_nonzero_exit_returns_engine_error(tmp_path: Path) -> None:
    runner, _ = _make_runner(stdout=b"", stderr=b"trivy DB stale", returncode=2)
    engine = TrivyEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.status == "engine_error"
    assert "exit 2" in result.message


async def test_malformed_json_returns_engine_error(tmp_path: Path) -> None:
    runner, _ = _make_runner(stdout=b"not json", returncode=0)
    engine = TrivyEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.status == "engine_error"


async def test_partial_results_tolerated(tmp_path: Path) -> None:
    """One bad result entry shouldn't drop the whole batch."""
    runner, _ = _make_runner(
        stdout=json.dumps({
            "Results": [
                "not a dict",                     # bad
                {"Target": "pom.xml",
                 "Vulnerabilities": [_vuln()]},   # good
            ],
        }).encode(),
        returncode=1,
    )
    engine = TrivyEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.status == "ok"
    assert len(result.findings) == 1


async def test_results_field_missing(tmp_path: Path) -> None:
    """Trivy can output `{}` for empty repos — handle gracefully."""
    runner, _ = _make_runner(stdout=b"{}", returncode=0)
    engine = TrivyEngine(runner=runner)
    result = await engine.scan(tmp_path, service_name="tap")
    assert result.status == "ok"
    assert result.findings == []
