"""Trufflehog engine — deep secrets scanner.

Wraps the `trufflehog` CLI in filesystem mode. Trufflehog ships 800+
detector types and (optionally) live credential verification, both
significantly broader than the secret scanning bundled into Trivy.

We run filesystem mode because `SourceFetcher` pulls GitLab's
`archive.tar.gz` — there's no `.git/` history at the code root.
git-history walking is left as future work (would require switching
the source fetcher to `git clone`, an architectural change).

Output format
-------------
Trufflehog `--json` emits one JSON object per line on stdout. Each
finding looks like:

  {
    "SourceMetadata": {
      "Data": {
        "Filesystem": {
          "file": "/abs/path/src/Config.java",
          "line": 23
        }
      }
    },
    "DetectorName": "AWS",
    "DetectorType": 2,
    "Verified": false,
    "Raw": "AKIAIOSFODNN7EXAMPLE",
    "RawV2": "...",
    "Redacted": "AKIA****EXMP"
  }

We map this to FindingInput as:
  rule_id     = DetectorName (e.g. "AWS", "GithubPAT", "PrivateKey")
  severity    = HIGH for all secrets (verified or not)
  file_path   = repo-relative path
  line_number = line
  message     = "<detector_name> credential detected" (+ "(verified)" if so)
  cwe_id      = CWE-798 (hardcoded credentials)
  raw_output  = the full JSON line as-is

Per user decision, the raw secret value is stored as-is in raw_output
for full auditability. Deployments are responsible for protecting the
database accordingly.

Failure modes (failure-isolated per ADR-0012 §5):
  - Binary missing → 'skipped' (TRUFFLEHOG_OPTIONAL=True default)
  - Timeout        → 'timeout'
  - Non-zero exit  → 'engine_error' (but exit 183 = "found secrets" is
                     trufflehog's signal-success-on-finding behavior)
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

ENGINE_NAME = "trufflehog"

# Trufflehog returns exit code 183 when secrets are found AND --fail
# was passed; in our default invocation (no --fail), it exits 0 on
# success regardless. Accept 0 only; document the 183 case for clarity.
_OK_EXIT_CODES = (0,)


class TrufflehogEngine:
    """Run `trufflehog` against a local code root and produce FindingInput rows."""

    engine_name = ENGINE_NAME   # unified identity (findings.engine == scan_engine_runs)

    def __init__(
        self,
        *,
        timeout_seconds: int | None = None,
        optional: bool | None = None,
        verify: bool | None = None,
        only_verified: bool | None = None,
        runner: SubprocessRunner | None = None,
        binary: str | None = None,
    ) -> None:
        self._timeout = float(
            timeout_seconds or settings.TRUFFLEHOG_TIMEOUT_SECONDS
        )
        self._optional = (
            optional if optional is not None else settings.TRUFFLEHOG_OPTIONAL
        )
        self._verify = (
            verify if verify is not None else settings.TRUFFLEHOG_VERIFY
        )
        self._only_verified = (
            only_verified if only_verified is not None
            else settings.TRUFFLEHOG_ONLY_VERIFIED
        )
        self._runner = runner or default_runner
        self._binary = binary or settings.TRUFFLEHOG_BINARY

    async def scan(
        self, code_root: Path, *, service_name: str, sha: str | None = None, **_kw,
    ) -> ScanResult:
        argv = self._build_argv(code_root)
        logger.info(
            "trufflehog scan starting: service=%s code_root=%s verify=%s",
            service_name, code_root, self._verify,
        )
        try:
            result = await self._runner(argv, self._timeout)
        except asyncio.TimeoutError:
            return ScanResult(
                status="timeout", findings=[],
                message=f"trufflehog exceeded {self._timeout}s",
            )
        except FileNotFoundError:
            level = logger.warning if self._optional else logger.error
            level(
                "trufflehog binary not found at %r — engine will be skipped",
                self._binary,
            )
            return ScanResult(
                status="skipped", findings=[],
                message=f"binary {self._binary!r} not found",
            )

        if result.returncode not in _OK_EXIT_CODES:
            stderr_text = result.stderr.decode("utf-8", errors="replace")
            logger.error(
                "trufflehog failed: service=%s rc=%d stderr=%s",
                service_name, result.returncode, stderr_text[:500],
            )
            return ScanResult(
                status="engine_error", findings=[],
                message=f"exit {result.returncode}: {stderr_text[:200]}",
            )

        try:
            findings = _parse_jsonl(
                result.stdout, service_name=service_name, code_root=code_root,
            )
        except json.JSONDecodeError as exc:
            logger.exception("trufflehog: malformed JSON output: %s", exc)
            return ScanResult(
                status="engine_error", findings=[],
                message=f"malformed JSON: {exc}",
            )

        logger.info(
            "trufflehog scan done: service=%s findings=%d",
            service_name, len(findings),
        )
        return ScanResult(status="ok", findings=findings)

    def _build_argv(self, code_root: Path) -> list[str]:
        argv = [
            self._binary, "filesystem",
            "--json",
            "--no-update",
        ]
        if not self._verify:
            argv.append("--no-verification")
        if self._only_verified:
            argv.append("--only-verified")
        argv.append(str(code_root))
        return argv


# ── Output parsing ───────────────────────────────────────────────────


def _parse_jsonl(
    stdout: bytes, *, service_name: str, code_root: Path,
) -> list[FindingInput]:
    """Parse Trufflehog's JSONL stdout into FindingInput rows.

    Each non-empty line is expected to be a finding object. Blank lines
    and lines beginning with `{` that fail to parse are skipped with a
    warning (Trufflehog occasionally interleaves diagnostic JSON).
    """
    findings: list[FindingInput] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith(b"{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            logger.warning(
                "trufflehog: skipped non-JSON output line: %s",
                line[:200].decode("utf-8", errors="replace"),
            )
            continue

        detector = payload.get("DetectorName") or "Unknown"
        verified = bool(payload.get("Verified"))
        file_path, line_number = _extract_location(payload, code_root)

        message_parts = [f"{detector} credential detected"]
        if verified:
            message_parts.append("(live-verified)")
        message = " ".join(message_parts)

        findings.append(FindingInput(
            service_name=service_name,
            engine=ENGINE_NAME,
            rule_id=detector,
            # Verified credentials are unambiguously CRITICAL; non-verified
            # still warrant HIGH treatment because static FP rate is low
            # for Trufflehog's specific detectors (vs entropy-based tools).
            severity="CRITICAL" if verified else "HIGH",
            file_path=file_path,
            line_number=line_number,
            message=message,
            cwe_id="CWE-798",   # Use of Hard-coded Credentials
            cve_id=None,
            raw_output=payload,
        ))
    return findings


def _extract_location(
    payload: dict, code_root: Path,
) -> tuple[str | None, int | None]:
    """Pull `(file, line)` out of `SourceMetadata.Data.Filesystem`.

    Falls back to None on shape mismatch — some Trufflehog detector
    types (e.g. environment / config-only checks) emit synthetic
    findings without a file location.
    """
    md = (payload.get("SourceMetadata") or {}).get("Data") or {}
    fs = md.get("Filesystem") or md.get("Git") or {}
    raw_file = fs.get("file")
    line = fs.get("line")
    try:
        line_int = int(line) if line is not None else None
    except (TypeError, ValueError):
        line_int = None

    if not raw_file:
        return None, line_int

    p = Path(raw_file)
    if p.is_absolute():
        try:
            return p.relative_to(code_root.resolve()).as_posix(), line_int
        except ValueError:
            return p.as_posix(), line_int
    return p.as_posix(), line_int
