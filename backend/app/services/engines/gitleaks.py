"""Gitleaks engine — secrets scanner (corroborates Trufflehog).

Wraps the `gitleaks` CLI in directory mode (`gitleaks dir --no-git`).
Gitleaks uses a different rule engine than Trufflehog (regex + entropy
over a curated rule set vs Trufflehog's 800+ detectors), so the two
disagree on recall. Running both and letting cross-engine corroboration
(ADR-0016) group agreements on the same file:line + CWE-798 raises
confidence and lowers each tool's individual false-negative rate.

We run directory mode (no git history) because `SourceFetcher` pulls
GitLab's `archive.tar.gz` — there's no `.git/` at the code root.

Exit-code handling
------------------
Gitleaks' default exit codes conflate two outcomes: 1 means "leaks found
OR a runtime error". We pass `--exit-code 0` so a successful run (leaks
or not) returns 0, and any non-zero is an unambiguous engine error. The
findings themselves come from the JSON report file, not the exit code.

Output format
-------------
`gitleaks dir <path> --report-format json --report-path <file>` writes a
JSON array of findings:

  [
    {
      "Description": "AWS Access Key",
      "RuleID": "aws-access-token",
      "File": "src/config.js",
      "StartLine": 5,
      "Secret": "AKIA...",
      "Match": "...",
      "Entropy": 3.65,
      "Tags": []
    }
  ]

`File` is already relative to the scanned path.

Failure modes (failure-isolated per ADR-0012 §5):
  - Binary missing → 'skipped' (GITLEAKS_OPTIONAL=True default)
  - Timeout        → 'timeout'
  - Non-zero exit  → 'engine_error' (see exit-code handling above)
  - Malformed JSON → 'engine_error'

Per the same decision as Trufflehog, the raw secret value is preserved
in raw_output for auditability; deployments must protect the DB.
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

ENGINE_NAME = "gitleaks"

# We force `--exit-code 0` so success (leaks or not) is 0; anything else
# is a real error.
_OK_EXIT_CODES = (0,)


class GitleaksEngine:
    """Run `gitleaks` against a local code root and produce FindingInput rows."""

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
            else settings.GITLEAKS_TIMEOUT_SECONDS
        )
        self._optional = optional if optional is not None else settings.GITLEAKS_OPTIONAL
        self._runner = runner or default_runner
        self._binary = binary or settings.GITLEAKS_BINARY

    async def scan(
        self, code_root: Path, *, service_name: str, sha: str | None = None, **_kw,
    ) -> ScanResult:
        with tempfile.TemporaryDirectory(prefix="gitleaks-out-") as out_dir:
            report_path = Path(out_dir) / "gitleaks-report.json"
            argv = [
                self._binary, "dir",
                str(code_root),
                "--no-git",
                "--report-format", "json",
                "--report-path", str(report_path),
                # Disambiguate "found secrets" (→ 0) from real errors (→ non-0).
                "--exit-code", "0",
                "--no-banner",
            ]
            logger.info(
                "gitleaks scan starting: service=%s code_root=%s",
                service_name, code_root,
            )

            try:
                result = await self._runner(argv, self._timeout)
            except asyncio.TimeoutError:
                return ScanResult(
                    status="timeout", findings=[],
                    message=f"gitleaks exceeded {self._timeout}s",
                )
            except FileNotFoundError:
                level = logger.warning if self._optional else logger.error
                level(
                    "gitleaks binary not found at %r — engine will be skipped",
                    self._binary,
                )
                return ScanResult(
                    status="skipped", findings=[],
                    message=f"binary {self._binary!r} not found",
                )

            if result.returncode not in _OK_EXIT_CODES:
                stderr_text = result.stderr.decode("utf-8", errors="replace")
                logger.error(
                    "gitleaks failed: service=%s rc=%d stderr=%s",
                    service_name, result.returncode, stderr_text[:500],
                )
                return ScanResult(
                    status="engine_error", findings=[],
                    message=f"exit {result.returncode}: {stderr_text[:200]}",
                )

            if not report_path.is_file():
                # Some gitleaks versions skip writing the report when no
                # leaks are found — a missing file with OK exit = 0 findings.
                logger.info(
                    "gitleaks scan done: service=%s findings=0 (no report)",
                    service_name,
                )
                return ScanResult(status="ok", findings=[])

            try:
                payload = json.loads(report_path.read_text(encoding="utf-8") or "[]")
            except (OSError, json.JSONDecodeError) as exc:
                logger.exception(
                    "gitleaks: could not read report at %s: %s", report_path, exc,
                )
                return ScanResult(
                    status="engine_error", findings=[],
                    message=f"malformed JSON: {exc}",
                )

            findings = _parse_report(payload, service_name, code_root)
            logger.info(
                "gitleaks scan done: service=%s findings=%d",
                service_name, len(findings),
            )
            return ScanResult(status="ok", findings=findings)


# ── Output parsing ───────────────────────────────────────────────────


def _parse_report(
    payload: object, service_name: str, code_root: Path,
) -> list[FindingInput]:
    """Map gitleaks' JSON array of findings to FindingInput rows.

    Every secret is CWE-798 (hard-coded credentials) and HIGH — the same
    tagging Trufflehog uses, so ADR-0016 corroboration can group the two
    engines' hits on identical file:line.
    """
    if not isinstance(payload, list):
        return []
    out: list[FindingInput] = []
    for r in payload:
        if not isinstance(r, dict):
            continue
        try:
            rule_id = r.get("RuleID") or "unknown"
            description = r.get("Description") or f"{rule_id} secret detected"
            out.append(FindingInput(
                service_name=service_name,
                engine=ENGINE_NAME,
                rule_id=rule_id,
                severity="HIGH",
                file_path=_normalize_path(r.get("File") or "", code_root),
                line_number=_safe_int(r.get("StartLine")),
                message=description,
                cwe_id="CWE-798",   # Use of Hard-coded Credentials
                cve_id=None,
                raw_output=r,
            ))
        except Exception as exc:
            logger.warning("gitleaks: skipped malformed result: %s", exc)
            continue
    return out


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
