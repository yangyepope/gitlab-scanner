"""Bandit engine — Python-specific SAST.

Wraps the `bandit` CLI (a Python package, so it ships on PATH via our
pyproject deps — no binary download). Bandit runs AST-based checks for
Python security anti-patterns (shell injection, weak crypto, insecure
deserialization, hardcoded passwords, etc.) that Semgrep's generic
`p/default` pack covers only partially.

Why this complements Semgrep
----------------------------
Semgrep gives broad multi-language recall; Bandit is a dedicated Python
checker with its own rule set (B-codes) and CWE tags. Cross-engine
corroboration (ADR-0016) merges overlapping HIGH hits on the same
file:line + CWE into higher-confidence groups.

Output format
-------------
`bandit -r <path> -f json` emits a single JSON object on stdout:

  {
    "results": [
      {
        "filename": "/code/app/os.py",
        "test_id": "B605",
        "test_name": "start_process_with_a_shell",
        "issue_severity": "HIGH",
        "issue_confidence": "HIGH",
        "issue_cwe": {"id": 78, "link": "..."},
        "issue_text": "Starting a process with a shell...",
        "line_number": 3
      }
    ],
    "errors": []
  }

Exit codes: 0 = no issues, 1 = issues found. Both are success for us —
we parse `results` regardless. Anything else is a real error.

Failure modes (failure-isolated per ADR-0012 §5):
  - Binary missing → 'skipped' (BANDIT_OPTIONAL=True default)
  - No Python files → 'skipped' (nothing for Bandit to do)
  - Timeout        → 'timeout'
  - Other exit code → 'engine_error'
  - Malformed JSON → 'engine_error'
"""
from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

from app.core.config import settings
from app.services.findings import FindingInput

from ._base import ScanResult, SubprocessRunner, default_runner

logger = logging.getLogger(__name__)

ENGINE_NAME = "bandit"

# 0 = clean, 1 = issues present. Anything else = real error.
_OK_EXIT_CODES = (0, 1)

# Bandit already emits LOW/MEDIUM/HIGH — pass through, default MEDIUM.
_SEVERITIES = {"LOW", "MEDIUM", "HIGH"}


class BanditEngine:
    """Run `bandit` against a local code root and produce FindingInput rows."""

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
            else settings.BANDIT_TIMEOUT_SECONDS
        )
        self._optional = optional if optional is not None else settings.BANDIT_OPTIONAL
        self._runner = runner or default_runner
        self._binary = binary or settings.BANDIT_BINARY

    async def scan(
        self, code_root: Path, *, service_name: str, sha: str | None = None, **_kw,
    ) -> ScanResult:
        # Bandit only understands Python. On a Java/JS repo it would emit
        # "No tests were run" and 0 findings — skip cleanly to save the walk.
        if not _has_python_files(code_root):
            return ScanResult(
                status="skipped", findings=[],
                message="no Python (*.py) files detected",
            )

        argv = [
            self._binary,
            "-r", str(code_root),
            "-f", "json",
            "-q",   # quiet: suppress the progress banner on stderr
        ]
        logger.info(
            "bandit scan starting: service=%s code_root=%s",
            service_name, code_root,
        )

        try:
            result = await self._runner(argv, self._timeout)
        except asyncio.TimeoutError:
            return ScanResult(
                status="timeout", findings=[],
                message=f"bandit exceeded {self._timeout}s",
            )
        except FileNotFoundError:
            level = logger.warning if self._optional else logger.error
            level(
                "bandit binary not found at %r — engine will be skipped",
                self._binary,
            )
            return ScanResult(
                status="skipped", findings=[],
                message=f"binary {self._binary!r} not found",
            )

        if result.returncode not in _OK_EXIT_CODES:
            stderr_text = result.stderr.decode("utf-8", errors="replace")
            logger.error(
                "bandit failed: service=%s rc=%d stderr=%s",
                service_name, result.returncode, stderr_text[:500],
            )
            return ScanResult(
                status="engine_error", findings=[],
                message=f"exit {result.returncode}: {stderr_text[:200]}",
            )

        try:
            payload = json.loads(result.stdout or b"{}")
        except json.JSONDecodeError as exc:
            logger.exception("bandit: malformed JSON output: %s", exc)
            return ScanResult(
                status="engine_error", findings=[],
                message=f"malformed JSON: {exc}",
            )

        findings = _parse_findings(payload, service_name, code_root)
        logger.info(
            "bandit scan done: service=%s findings=%d",
            service_name, len(findings),
        )
        return ScanResult(status="ok", findings=findings)


# ── Output parsing ───────────────────────────────────────────────────


def _parse_findings(
    payload: dict, service_name: str, code_root: Path,
) -> list[FindingInput]:
    """Map Bandit JSON `results[]` to our FindingInput shape."""
    out: list[FindingInput] = []
    for r in payload.get("results", []):
        try:
            severity = (r.get("issue_severity") or "").upper()
            if severity not in _SEVERITIES:
                severity = "MEDIUM"
            out.append(FindingInput(
                service_name=service_name,
                engine=ENGINE_NAME,
                rule_id=r.get("test_id") or "unknown",
                severity=severity,
                file_path=_normalize_path(r.get("filename") or "", code_root),
                line_number=_safe_int(r.get("line_number")),
                message=r.get("issue_text"),
                cwe_id=_extract_cwe(r.get("issue_cwe")),
                cve_id=None,
                raw_output=r,
            ))
        except Exception as exc:
            logger.warning("bandit: skipped malformed result: %s", exc)
            continue
    return out


def _extract_cwe(cwe_field: object) -> str | None:
    """Bandit emits `issue_cwe` as {"id": 78, "link": ...} or None/"N/A"."""
    if isinstance(cwe_field, dict):
        cwe_id = cwe_field.get("id")
        if cwe_id is not None:
            return f"CWE-{cwe_id}"
    return None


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


def _has_python_files(code_root: Path) -> bool:
    """Cheap bounded walk — True as soon as a *.py file is found.

    Bounded to ~5000 files so a huge non-Python monorepo doesn't walk
    its entire tree just to conclude "no Python here" (mirrors
    dependency_check._has_any_manifest)."""
    if not code_root.exists() or not code_root.is_dir():
        return False
    seen = 0
    for p in code_root.rglob("*"):
        if seen >= 5000:
            break
        if p.suffix == ".py" and p.is_file():
            return True
        seen += 1
    return False
