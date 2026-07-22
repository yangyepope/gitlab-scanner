"""Semgrep engine — wraps `semgrep` CLI as subprocess.

Implements the engine contract from ADR-0012 §5:
  - Input:  local code root (Path)
  - Output: list[FindingInput]
  - Failure isolated: never raises, returns ScanResult with status flag
  - Timeout per engine: configurable via Settings

The CLI runner is injected so tests can substitute a canned subprocess
result without actually invoking Semgrep.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from pathlib import Path

from app.core.config import settings
from app.services.findings import FindingInput

from ._base import (
    RunnerResult,
    ScanResult,
    ScanStatus,
    SubprocessRunner,
    default_runner,
)

logger = logging.getLogger(__name__)

ENGINE_NAME = "semgrep"

# Semgrep exit code 0 = clean, 1 = findings present, anything else = real error
_OK_EXIT_CODES = (0, 1)


# Re-export for backward compatibility (test files import these from semgrep)
__all__ = [
    "ENGINE_NAME",
    "RunnerResult",
    "ScanResult",
    "ScanStatus",
    "SemgrepEngine",
    "SubprocessRunner",
]


class SemgrepEngine:
    """Run `semgrep` against a local code root and produce FindingInput rows."""

    engine_name = ENGINE_NAME   # unified identity (findings.engine == scan_engine_runs)

    def __init__(
        self,
        *,
        rules: list[str] | None = None,
        timeout_seconds: int | None = None,
        optional: bool | None = None,
        runner: SubprocessRunner | None = None,
        binary: str | None = None,
    ) -> None:
        self._rules = rules or list(settings.SEMGREP_RULES)
        self._timeout = float(
            timeout_seconds if timeout_seconds is not None
            else settings.SEMGREP_TIMEOUT_SECONDS
        )
        self._optional = optional if optional is not None else settings.SEMGREP_OPTIONAL
        self._runner = runner or default_runner
        self._binary = binary or settings.SEMGREP_BINARY

    async def scan(self, code_root: Path, *, service_name: str, sha: str | None = None, **_kw) -> ScanResult:
        """Run semgrep against `code_root`. Never raises — returns
        ScanResult with status flag for the orchestrator to handle.
        """
        argv = [
            self._binary,
            "--json",
            "--quiet",
            "--no-rewrite-rule-ids",
            "--metrics=off",
        ]
        for rule in self._rules:
            argv.extend(["--config", rule])
        argv.append(str(code_root))

        logger.info(
            "semgrep scan starting: service=%s rules=%s code_root=%s",
            service_name, self._rules, code_root,
        )

        try:
            result = await self._runner(argv, self._timeout)
        except asyncio.TimeoutError:
            return ScanResult(
                status="timeout",
                findings=[],
                message=f"semgrep exceeded {self._timeout}s",
            )
        except FileNotFoundError:
            level = logger.warning if self._optional else logger.error
            level(
                "semgrep binary not found at %r; engine will be skipped",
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
                "semgrep failed: service=%s rc=%d stderr=%s",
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
            logger.exception("semgrep: malformed JSON output: %s", exc)
            return ScanResult(
                status="engine_error",
                findings=[],
                message=f"malformed JSON: {exc}",
            )

        findings = _parse_findings(payload, service_name, code_root)
        logger.info(
            "semgrep scan done: service=%s findings=%d",
            service_name, len(findings),
        )
        return ScanResult(status="ok", findings=findings)


# ── Output parsing ───────────────────────────────────────────────────


# Semgrep ERROR/WARNING/INFO mapped to our normalized severity.
_SEVERITY_MAP = {
    "ERROR":   "HIGH",
    "WARNING": "MEDIUM",
    "INFO":    "LOW",
}

_RE_CWE = re.compile(r"CWE-\d+")


def _parse_findings(
    payload: dict, service_name: str, code_root: Path
) -> list[FindingInput]:
    """Map Semgrep JSON `results[]` to our FindingInput shape."""
    out: list[FindingInput] = []
    for r in payload.get("results", []):
        try:
            extra = r.get("extra") or {}
            metadata = extra.get("metadata") or {}

            raw_path = r.get("path") or ""
            # Make path relative to code_root if it came back absolute.
            file_path = _normalize_path(raw_path, code_root)

            severity_raw = (extra.get("severity") or "").upper()
            severity = _SEVERITY_MAP.get(severity_raw, "MEDIUM")

            out.append(FindingInput(
                service_name=service_name,
                engine=ENGINE_NAME,
                rule_id=r.get("check_id") or "unknown",
                severity=severity,
                file_path=file_path,
                line_number=_safe_int(_get_nested(r, "start", "line")),
                message=extra.get("message"),
                cwe_id=_first_cwe(metadata),
                cve_id=None,
                raw_output=r,
            ))
        except Exception as exc:
            logger.warning("semgrep: skipped malformed result: %s", exc)
            continue
    return out


def _get_nested(obj: dict, *keys) -> object:
    for k in keys:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(k)
    return obj


def _safe_int(v: object) -> int | None:
    try:
        return int(v) if v is not None else None
    except (TypeError, ValueError):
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


def _first_cwe(metadata: dict) -> str | None:
    """Pull the first 'CWE-NNN' out of metadata.cwe (which may be string,
    list of strings, or absent)."""
    cwe_field = metadata.get("cwe")
    if cwe_field is None:
        return None
    candidates = cwe_field if isinstance(cwe_field, list) else [cwe_field]
    for c in candidates:
        if not isinstance(c, str):
            continue
        m = _RE_CWE.search(c)
        if m:
            return m.group(0)
    return None
