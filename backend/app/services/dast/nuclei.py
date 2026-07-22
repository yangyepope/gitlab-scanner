"""Nuclei engine — the first bounded DAST (active) scanner (DISC-005 线二).

Unlike the SAST engines (which read a local `code_root`), a DAST engine
sends real requests at a *running target*. Authorization is decided by the
scope gate (`dast.scope.resolve_dast_target`) BEFORE this engine is ever
invoked — this class assumes the `target_url` it receives is already
authorized and simply runs the scan. Keeping the gate upstream (not here)
mirrors the "check once at the single entry point" rule; the engine stays a
thin, testable subprocess wrapper.

nuclei is a single Go binary (installed by bin/install-tools.sh, like
trivy/gitleaks) — no Docker-in-Docker needed for it. Heavier arsenal tools
(ZAP/sqlmap) that warrant a container image come in a later step.

Invocation
----------
`nuclei -u <target_url> -jsonl -silent -disable-update-check
        [-severity <list>] [-t <templates_dir>]`

`-jsonl` emits one JSON object per finding to stdout. Exit code is 0 whether
or not findings are produced; a non-zero exit is a real error.

Output (one JSON object per line):
  {
    "template-id": "CVE-2021-44228",
    "info": {
      "name": "Apache Log4j RCE",
      "severity": "critical",
      "classification": {"cwe-id": ["CWE-502"], "cve-id": ["CVE-2021-44228"]}
    },
    "type": "http",
    "host": "staging.acme.internal",
    "matched-at": "http://staging.acme.internal/api/x",
    "matcher-name": "..."
  }

Failure isolation (ADR-0012 §5 — never raises):
  - Binary missing → 'skipped' (NUCLEI_OPTIONAL=True default)
  - Timeout        → 'timeout'
  - Non-zero exit  → 'engine_error'
"""
from __future__ import annotations

import asyncio
import json
import logging

from app.core.config import settings
from app.services.engines._base import ScanResult, SubprocessRunner, default_runner
from app.services.findings import FindingInput

logger = logging.getLogger(__name__)

ENGINE_NAME = "nuclei"

# nuclei severity (lowercase) → platform severity vocab (uppercase).
_SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
    "unknown": "LOW",
}


class NucleiEngine:
    """Run `nuclei` against an authorized target URL → FindingInput rows."""

    engine_name = ENGINE_NAME   # unified identity (findings.engine == scan_engine_runs)

    def __init__(
        self,
        *,
        timeout_seconds: int | None = None,
        optional: bool | None = None,
        runner: SubprocessRunner | None = None,
        binary: str | None = None,
        severities: str | None = None,
        templates_dir: str | None = None,
    ) -> None:
        self._timeout = float(
            timeout_seconds if timeout_seconds is not None
            else settings.NUCLEI_TIMEOUT_SECONDS
        )
        self._optional = optional if optional is not None else settings.NUCLEI_OPTIONAL
        self._runner = runner or default_runner
        self._binary = binary or settings.NUCLEI_BINARY
        # Empty string → let nuclei run its full template set.
        self._severities = (
            severities if severities is not None else settings.NUCLEI_SEVERITY
        ).strip()
        self._templates_dir = (
            templates_dir if templates_dir is not None
            else settings.NUCLEI_TEMPLATES_DIR
        ).strip()

    async def scan(
        self, target_url: str, *, service_name: str, project: str = "default", **_kw,
    ) -> ScanResult:
        argv = [
            self._binary,
            "-u", target_url,
            "-jsonl",
            "-silent",
            "-disable-update-check",
        ]
        if self._severities:
            argv += ["-severity", self._severities]
        if self._templates_dir:
            argv += ["-t", self._templates_dir]

        logger.info(
            "nuclei scan starting: service=%s target=%s severities=%s",
            service_name, target_url, self._severities or "(all)",
        )

        try:
            result = await self._runner(argv, self._timeout)
        except asyncio.TimeoutError:
            return ScanResult(
                status="timeout", findings=[],
                message=f"nuclei exceeded {self._timeout}s",
            )
        except FileNotFoundError:
            level = logger.warning if self._optional else logger.error
            level(
                "nuclei binary not found at %r — engine will be skipped",
                self._binary,
            )
            return ScanResult(
                status="skipped", findings=[],
                message=f"binary {self._binary!r} not found",
            )

        if result.returncode != 0:
            stderr_text = result.stderr.decode("utf-8", errors="replace")
            logger.error(
                "nuclei failed: service=%s rc=%d stderr=%s",
                service_name, result.returncode, stderr_text[:500],
            )
            return ScanResult(
                status="engine_error", findings=[],
                message=f"exit {result.returncode}: {stderr_text[:200]}",
            )

        findings = _parse_jsonl(
            result.stdout.decode("utf-8", errors="replace"),
            service_name, project,
        )
        logger.info(
            "nuclei scan done: service=%s target=%s findings=%d",
            service_name, target_url, len(findings),
        )
        return ScanResult(status="ok", findings=findings)


# ── Output parsing ───────────────────────────────────────────────────


def _parse_jsonl(
    stdout: str, service_name: str, project: str,
) -> list[FindingInput]:
    """Map nuclei's JSONL output to FindingInput rows.

    One JSON object per line; blank/garbage lines are skipped rather than
    failing the whole scan (a single bad line shouldn't drop good findings).
    """
    out: list[FindingInput] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            logger.warning("nuclei: skipped non-JSON output line: %.120s", line)
            continue
        if not isinstance(rec, dict):
            continue
        try:
            out.append(_to_finding(rec, service_name, project))
        except Exception as exc:
            logger.warning("nuclei: skipped malformed result: %s", exc)
            continue
    return out


def _to_finding(rec: dict, service_name: str, project: str) -> FindingInput:
    info = rec.get("info") or {}
    classification = info.get("classification") or {}

    rule_id = rec.get("template-id") or "unknown"
    name = info.get("name") or rule_id
    matched_at = rec.get("matched-at") or rec.get("host") or ""
    matcher = rec.get("matcher-name")

    severity = _SEVERITY_MAP.get(
        str(info.get("severity", "")).strip().lower(), "LOW"
    )

    parts = [name]
    if matcher:
        parts.append(f"[{matcher}]")
    message = " ".join(parts)

    return FindingInput(
        service_name=service_name,
        engine=ENGINE_NAME,
        rule_id=rule_id,
        severity=severity,
        project=project,
        # DAST findings are URL-located. `file_path` carries the matched-at
        # URL so the dedup key (which includes file_path) keeps hits of the
        # same template at DIFFERENT URLs as distinct findings — otherwise
        # they'd collapse to one row. DAST findings never enter the SAST L2
        # interface-attribution path (that runs only in RealScanner), so
        # putting a URL here is safe.
        file_path=matched_at or None,
        line_number=None,
        message=message,
        cwe_id=_first(classification.get("cwe-id")),
        cve_id=_first(classification.get("cve-id")),
        raw_output=rec,
    )


def _first(v: object) -> str | None:
    """First element of a nuclei classification list (cwe-id/cve-id), or None.

    nuclei emits these as lists; the writer normalizes CWE formatting.
    """
    if isinstance(v, list):
        return str(v[0]) if v else None
    if isinstance(v, str):
        return v or None
    return None
