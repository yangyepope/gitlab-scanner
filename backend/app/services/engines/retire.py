"""Retire.js engine — known-vulnerable JavaScript/Node dependency scanner.

Wraps the `retire` CLI (npm package). Retire.js detects JS libraries with
public vulnerabilities — both bundled front-end libs (e.g. an old
`jquery.min.js` checked into the repo) and npm dependencies — matching
against its own curated advisory DB.

Why this complements Trivy / Dependency-Check
---------------------------------------------
Dependency-Check has strong Java/Maven coverage; Trivy leans on OS/container
and lockfile ecosystems. Neither reliably flags *vendored* front-end JS
(a `.js` file committed into the tree, not a lockfile entry). Retire.js
is purpose-built for that. Cross-engine corroboration (ADR-0016) merges
agreed CVE hits into higher-confidence groups.

Output format
-------------
`retire --path <dir> --outputformat json --outputpath <file>` writes:

  {
    "version": "5.x",
    "data": [
      {
        "file": "static/js/jquery-1.8.3.min.js",
        "results": [
          {
            "component": "jquery",
            "version": "1.8.3",
            "vulnerabilities": [
              {
                "severity": "medium",
                "identifiers": {"CVE": ["CVE-2012-6708"], "summary": "..."},
                "info": ["https://..."]
              }
            ]
          }
        ]
      }
    ]
  }

We write to a tempfile (NOT stdout): retire.js has a long-standing bug
where `--outputformat json` on a dir with findings switches output from
stdout to stderr, so capturing stdout is unreliable (RetireJS#356).

Exit codes: 0 = clean, 13 = vulnerabilities found (retire's default).
Both are success. Anything else is a real error.

Failure modes (failure-isolated per ADR-0012 §5):
  - Binary missing  → 'skipped' (RETIRE_OPTIONAL=True default; needs Node)
  - No JS present    → 'skipped'
  - Timeout          → 'timeout'
  - Other exit code  → 'engine_error'
  - Malformed JSON   → 'engine_error'
"""
from __future__ import annotations

import asyncio
import json
import logging
import tempfile
from pathlib import Path

from app.core.config import settings
from app.services.findings import FindingInput

from ._base import ScanResult, SubprocessRunner, default_runner

logger = logging.getLogger(__name__)

ENGINE_NAME = "retire"

# 0 = clean, 13 = vulnerabilities found (retire's default --exitwith).
# Anything else = real error.
_OK_EXIT_CODES = (0, 13)

# retire.js severities → our normalized scale.
_SEVERITY_MAP = {
    "low":      "LOW",
    "medium":   "MEDIUM",
    "high":     "HIGH",
    "critical": "CRITICAL",
}


class RetireEngine:
    """Run `retire` against a local code root; emit JS dependency CVE findings."""

    engine_name = ENGINE_NAME   # unified identity (findings.engine == scan_engine_runs)

    def __init__(
        self,
        *,
        timeout_seconds: int | None = None,
        optional: bool | None = None,
        runner: SubprocessRunner | None = None,
        binary: str | None = None,
    ) -> None:
        self._timeout = float(
            timeout_seconds if timeout_seconds is not None
            else settings.RETIRE_TIMEOUT_SECONDS
        )
        self._optional = optional if optional is not None else settings.RETIRE_OPTIONAL
        self._runner = runner or default_runner
        self._binary = binary or settings.RETIRE_BINARY

    async def scan(
        self, code_root: Path, *, service_name: str, sha: str | None = None, **_kw,
    ) -> ScanResult:
        # No JS anywhere → nothing for retire to do. Skip cleanly.
        if not _has_js(code_root):
            return ScanResult(
                status="skipped", findings=[],
                message="no JavaScript (*.js / package.json) detected",
            )

        with tempfile.TemporaryDirectory(prefix="retire-out-") as out_dir:
            report_path = Path(out_dir) / "retire-report.json"
            argv = [
                self._binary,
                "--path", str(code_root),
                "--outputformat", "json",
                "--outputpath", str(report_path),
            ]
            logger.info(
                "retire scan starting: service=%s code_root=%s",
                service_name, code_root,
            )

            try:
                result = await self._runner(argv, self._timeout)
            except asyncio.TimeoutError:
                return ScanResult(
                    status="timeout", findings=[],
                    message=f"retire exceeded {self._timeout}s",
                )
            except FileNotFoundError:
                level = logger.warning if self._optional else logger.error
                level(
                    "retire binary not found at %r — engine will be skipped "
                    "(requires Node.js)", self._binary,
                )
                return ScanResult(
                    status="skipped", findings=[],
                    message=f"binary {self._binary!r} not found",
                )

            if result.returncode not in _OK_EXIT_CODES:
                stderr_text = result.stderr.decode("utf-8", errors="replace")
                logger.error(
                    "retire failed: service=%s rc=%d stderr=%s",
                    service_name, result.returncode, stderr_text[:500],
                )
                return ScanResult(
                    status="engine_error", findings=[],
                    message=f"exit {result.returncode}: {stderr_text[:200]}",
                )

            if not report_path.is_file():
                # retire writes the report only when it ran to completion;
                # a missing file with an OK exit means "nothing found".
                logger.info(
                    "retire scan done: service=%s findings=0 (no report)",
                    service_name,
                )
                return ScanResult(status="ok", findings=[])

            try:
                payload = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                logger.exception(
                    "retire: could not read report at %s: %s", report_path, exc,
                )
                return ScanResult(
                    status="engine_error", findings=[],
                    message=f"malformed JSON: {exc}",
                )

            findings = _parse_report(payload, service_name, code_root)
            logger.info(
                "retire scan done: service=%s findings=%d",
                service_name, len(findings),
            )
            return ScanResult(status="ok", findings=findings)


# ── Output parsing ───────────────────────────────────────────────────


def _parse_report(
    payload: dict, service_name: str, code_root: Path,
) -> list[FindingInput]:
    """Flatten retire's data[].results[].vulnerabilities[] into FindingInput.

    One finding per (file, component, vulnerability). CVE (when present)
    is the corroboration axis shared with Trivy / Dependency-Check.
    """
    out: list[FindingInput] = []
    for entry in payload.get("data", []):
        file_path = _normalize_path(entry.get("file") or "", code_root)
        for comp in entry.get("results", []):
            component = comp.get("component") or "unknown"
            version = comp.get("version") or "?"
            for vuln in comp.get("vulnerabilities", []):
                try:
                    out.append(_build_finding(
                        service_name, file_path, component, version, vuln,
                    ))
                except Exception as exc:
                    logger.warning("retire: skipped malformed vuln: %s", exc)
                    continue
    return out


def _build_finding(
    service_name: str, file_path: str | None,
    component: str, version: str, vuln: dict,
) -> FindingInput:
    identifiers = vuln.get("identifiers") or {}
    cve = _first_cve(identifiers)
    summary = identifiers.get("summary") or f"{component} {version} has a known vulnerability"
    severity = _SEVERITY_MAP.get((vuln.get("severity") or "").lower(), "MEDIUM")
    return FindingInput(
        service_name=service_name,
        engine=ENGINE_NAME,
        # rule_id keyed on component so repeated hits on the same lib group;
        # CVE lives in cve_id for cross-engine corroboration.
        rule_id=f"{component}@{version}",
        severity=severity,
        file_path=file_path,
        line_number=None,   # retire reports file-level, not line-level
        message=summary,
        cwe_id=None,        # retire advisories carry CVE, not CWE
        cve_id=cve,
        raw_output=vuln,
    )


def _first_cve(identifiers: dict) -> str | None:
    cves = identifiers.get("CVE")
    if isinstance(cves, list) and cves:
        return str(cves[0])
    if isinstance(cves, str) and cves:
        return cves
    return None


def _normalize_path(raw_path: str, code_root: Path) -> str | None:
    if not raw_path:
        return None
    p = Path(raw_path)
    if p.is_absolute():
        try:
            return p.relative_to(code_root.resolve()).as_posix()
        except ValueError:
            return p.as_posix()
    return p.as_posix()


def _has_js(code_root: Path) -> bool:
    """Cheap bounded walk — True as soon as a *.js file or package.json
    is found. Bounded to ~5000 files (mirrors bandit._has_python_files)."""
    if not code_root.exists() or not code_root.is_dir():
        return False
    seen = 0
    for p in code_root.rglob("*"):
        if seen >= 5000:
            break
        if p.is_file() and (p.suffix == ".js" or p.name == "package.json"):
            return True
        seen += 1
    return False
