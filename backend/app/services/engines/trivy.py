"""Trivy engine — wraps `trivy fs` CLI to cover CVE / IaC / secrets in
one subprocess call.

Per ADR-0015 §8 "多引擎全开":
  - vuln  → dependency CVEs (pom.xml, go.mod, package.json, requirements.txt, ...)
  - misconfig → Dockerfile, k8s YAML, Terraform misconfigurations
  - secret → hardcoded secrets (overlap with Trufflehog; Trivy is a baseline)

Output is the Trivy `fs --format json` shape:

  {
    "ArtifactName": "<scan path>",
    "Results": [
      {
        "Target":           "pom.xml",
        "Type":             "pom",
        "Vulnerabilities":  [...],   // CVE findings
        "Misconfigurations":[...],   // IaC issues
        "Secrets":          [...],   // hardcoded
      },
      ...
    ]
  }

Each finding type has its own field layout; we map them all to a flat
`FindingInput` shape.

Failure modes (same as Semgrep, see _base.ScanResult):
  - "skipped"       — trivy binary not on PATH
  - "timeout"       — exceeded TRIVY_TIMEOUT_SECONDS
  - "engine_error"  — non-zero exit code or malformed JSON
  - "ok"            — clean run (with 0+ findings)
"""
from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

from app.core.config import settings
from app.services.findings import FindingInput

from ._base import (
    RunnerResult,
    ScanResult,
    SubprocessRunner,
    default_runner,
)

logger = logging.getLogger(__name__)

ENGINE_NAME = "trivy"

# Trivy: 0 = no vuln, 1 = vuln found (any severity), other = error
_OK_EXIT_CODES = (0, 1)


# Severity normalization: Trivy uses UPPER ("HIGH"); we keep this consistent
# with Semgrep mapping (HIGH / MEDIUM / LOW / CRITICAL).
_SEVERITY_NORMALIZE = {
    "CRITICAL": "CRITICAL",
    "HIGH":     "HIGH",
    "MEDIUM":   "MEDIUM",
    "LOW":      "LOW",
    "UNKNOWN":  "LOW",     # treat unknowns as lowest
}


class TrivyEngine:
    """Wraps `trivy fs` CLI. Produces findings across CVE / IaC / secrets."""

    engine_name = ENGINE_NAME   # unified identity (findings.engine == scan_engine_runs)

    def __init__(
        self,
        *,
        scanners: list[str] | None = None,
        severity: list[str] | None = None,
        timeout_seconds: int | None = None,
        optional: bool | None = None,
        runner: SubprocessRunner | None = None,
        binary: str | None = None,
    ) -> None:
        self._scanners = scanners if scanners is not None else list(settings.TRIVY_SCANNERS)
        self._severity = severity if severity is not None else list(settings.TRIVY_SEVERITY)
        self._timeout = float(
            timeout_seconds if timeout_seconds is not None
            else settings.TRIVY_TIMEOUT_SECONDS
        )
        self._optional = optional if optional is not None else settings.TRIVY_OPTIONAL
        self._runner = runner or default_runner
        self._binary = binary or settings.TRIVY_BINARY

    @staticmethod
    def _looks_rate_limited(result: ScanResult) -> bool:
        """Heuristic: did Trivy crash because a registry rate-limited us?

        Trivy emits the literal string "429 Too Many Requests" in stderr
        when it hits Maven Central / npm / etc. limits. Caller uses this
        to decide whether to retry in --offline-scan mode.

        Only fires on engine_error status (we don't second-guess a clean
        zero-finding result).
        """
        if result.status != "engine_error":
            return False
        return (
            "429 Too Many Requests" in result.message
            or "rate limit" in result.message.lower()
        )

    async def scan(
        self, code_root: Path, *, service_name: str, sha: str | None = None, **_kw,
    ) -> ScanResult:
        """Run `trivy fs` and produce findings. Never raises."""
        result = await self._run_trivy(code_root, service_name, offline=False)

        # If Trivy crashed against Maven Central / npm registry rate limits
        # (429), automatically retry once in --offline-scan mode. Online
        # mode catches more transitive-dep CVEs; offline still catches all
        # direct-dep CVEs and works in air-gapped / rate-limited envs.
        if self._looks_rate_limited(result):
            logger.warning(
                "trivy: upstream registry rate-limited; retrying with --offline-scan"
            )
            result = await self._run_trivy(code_root, service_name, offline=True)

        return result

    async def _run_trivy(
        self, code_root: Path, service_name: str, *, offline: bool,
    ) -> ScanResult:
        argv: list[str] = [
            self._binary, "fs",
            "--format", "json",
            "--quiet",
            "--no-progress",
        ]
        if offline:
            argv.append("--offline-scan")
        if self._scanners:
            argv.extend(["--scanners", ",".join(self._scanners)])
        if self._severity:
            argv.extend(["--severity", ",".join(self._severity)])
        argv.append(str(code_root))

        logger.info(
            "trivy scan starting: service=%s scanners=%s code_root=%s%s",
            service_name, self._scanners, code_root,
            " (offline)" if offline else "",
        )

        try:
            result = await self._runner(argv, self._timeout)
        except asyncio.TimeoutError:
            return ScanResult(
                status="timeout",
                findings=[],
                message=f"trivy exceeded {self._timeout}s",
            )
        except FileNotFoundError:
            level = logger.warning if self._optional else logger.error
            level(
                "trivy binary not found at %r; engine will be skipped",
                self._binary,
            )
            return ScanResult(
                status="skipped",
                findings=[],
                message=f"binary {self._binary!r} not found",
            )

        if result.returncode not in _OK_EXIT_CODES:
            stderr_text = result.stderr.decode("utf-8", errors="replace")
            logger.error(
                "trivy failed: service=%s rc=%d stderr=%s",
                service_name, result.returncode, stderr_text[:500],
            )
            return ScanResult(
                status="engine_error",
                findings=[],
                message=f"exit {result.returncode}: {stderr_text[:200]}",
            )

        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            stderr_text = result.stderr.decode("utf-8", errors="replace")
            stdout_text = result.stdout.decode("utf-8", errors="replace")
            logger.error(
                "trivy: malformed JSON output (rc=%d, stdout %d bytes, stderr %d bytes): %s",
                result.returncode, len(result.stdout), len(result.stderr), exc,
            )
            # Surface a sample of stdout + stderr to the log so the
            # operator can tell whether Trivy crashed, hit a bad pom, or
            # got rate-limited. Stderr first — that's where Trivy puts
            # parse/download warnings even when rc=0.
            if stderr_text.strip():
                logger.error("trivy stderr: %s", stderr_text[:1500])
            if stdout_text.strip():
                logger.error("trivy stdout (sample): %s", stdout_text[:500])
            return ScanResult(
                status="engine_error",
                findings=[],
                # Surface stderr tail in the message — the retry helper
                # (_looks_rate_limited) inspects this to decide whether
                # to retry in --offline-scan mode.
                message=(
                    f"malformed JSON: {exc} | stderr: {stderr_text[:600]}"
                ),
            )

        findings = _parse_findings(payload, service_name, code_root)
        logger.info(
            "trivy scan done: service=%s findings=%d", service_name, len(findings),
        )
        return ScanResult(status="ok", findings=findings)


# ── Output parsing ───────────────────────────────────────────────────


def _parse_findings(
    payload: dict, service_name: str, code_root: Path
) -> list[FindingInput]:
    """Map Trivy JSON results to FindingInput. Tolerant to partial schemas."""
    out: list[FindingInput] = []
    results = payload.get("Results")
    if not isinstance(results, list):
        return out

    for r in results:
        if not isinstance(r, dict):
            continue
        target = r.get("Target") or ""

        # 1. Vulnerabilities (CVE on dependencies)
        for v in r.get("Vulnerabilities") or []:
            finding = _parse_vulnerability(v, target, service_name)
            if finding is not None:
                out.append(finding)

        # 2. Misconfigurations (IaC)
        for m in r.get("Misconfigurations") or []:
            finding = _parse_misconfig(m, target, service_name)
            if finding is not None:
                out.append(finding)

        # 3. Secrets
        for s in r.get("Secrets") or []:
            finding = _parse_secret(s, target, service_name)
            if finding is not None:
                out.append(finding)

    return out


def _parse_vulnerability(v, target, service_name) -> FindingInput | None:
    if not isinstance(v, dict):
        return None
    cve_id = v.get("VulnerabilityID")
    if not isinstance(cve_id, str) or not cve_id:
        return None
    pkg = v.get("PkgName") or "?"
    installed = v.get("InstalledVersion") or "?"
    fixed = v.get("FixedVersion") or "?"
    title = v.get("Title") or cve_id
    severity = _norm_severity(v.get("Severity"))

    cwes_raw = v.get("CweIDs") or []
    cwe_id = cwes_raw[0] if cwes_raw else None

    message = (
        f"{title}\n"
        f"Package: {pkg} {installed} (fixed in {fixed})"
    )

    return FindingInput(
        service_name=service_name,
        engine=ENGINE_NAME,
        rule_id=f"trivy/vuln/{cve_id}",
        severity=severity,
        file_path=target,
        line_number=None,         # CVE findings are package-level, not line
        message=message,
        cwe_id=cwe_id if isinstance(cwe_id, str) else None,
        cve_id=cve_id,
        raw_output={"category": "vuln", "raw": v},
    )


def _parse_misconfig(m, target, service_name) -> FindingInput | None:
    if not isinstance(m, dict):
        return None
    rule_id = m.get("ID") or m.get("AVDID") or "AVD-UNKNOWN"
    title = m.get("Title") or rule_id
    description = m.get("Description") or ""
    severity = _norm_severity(m.get("Severity"))

    # Line: Trivy puts location in CauseMetadata
    cause = m.get("CauseMetadata") or {}
    start_line = cause.get("StartLine") or cause.get("Line")
    line_number = int(start_line) if isinstance(start_line, int) else None

    return FindingInput(
        service_name=service_name,
        engine=ENGINE_NAME,
        rule_id=f"trivy/misconfig/{rule_id}",
        severity=severity,
        file_path=target,
        line_number=line_number,
        message=f"{title}\n{description}".strip(),
        cwe_id=None,
        cve_id=None,
        raw_output={"category": "misconfig", "raw": m},
    )


def _parse_secret(s, target, service_name) -> FindingInput | None:
    if not isinstance(s, dict):
        return None
    rule_id = s.get("RuleID") or "unknown"
    title = s.get("Title") or "Hardcoded secret"
    category = s.get("Category") or ""
    severity = _norm_severity(s.get("Severity"))
    line_number = s.get("StartLine")
    if not isinstance(line_number, int):
        line_number = None

    return FindingInput(
        service_name=service_name,
        engine=ENGINE_NAME,
        rule_id=f"trivy/secret/{rule_id}",
        severity=severity,
        file_path=target,
        line_number=line_number,
        message=f"{title} ({category})".strip(),
        cwe_id="CWE-798",   # Trivy secrets always map to "Hard-coded Credentials"
        cve_id=None,
        raw_output={"category": "secret", "raw": s},
    )


def _norm_severity(raw) -> str:
    if not isinstance(raw, str):
        return "MEDIUM"
    return _SEVERITY_NORMALIZE.get(raw.upper(), "MEDIUM")
