"""CodeQL security engine — ADR-0015 §5 (second consumer of the shared DB).

Runs CodeQL's official security suite over the same database built by
`CodeQLDatabaseBuilder` (the call-graph provider built it first; this
engine reuses it). Produces normalized `FindingInput` rows from SARIF.

Per-language suite IDs come from Settings (CODEQL_SECURITY_SUITE_*) —
defaults are the `*-security-extended.qls` suites which lean recall over
precision, in line with the platform's stated priority ("最大程度的发
现问题").

Failure modes mirror SemgrepEngine — never raises; returns ScanResult
with a status flag.

Multi-language handling
-----------------------
A service may contain more than one language (per LanguageDetector).
For each *supported* language we build / reuse a DB and run its suite;
findings are merged. Unsupported languages (e.g. Lua) are skipped with a
debug log — Semgrep / Trivy still cover them.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import tempfile
from pathlib import Path

from app.core.config import settings
from app.services.dispatch import detect_languages
from app.services.findings import FindingInput

from ._base import ScanResult, SubprocessRunner, default_runner
from .codeql_database import (
    CodeQLDatabaseBuilder,
    codeql_ram_args,
    default_builder,
    is_codeql_supported,
)

logger = logging.getLogger(__name__)

ENGINE_NAME = "codeql"


# Language → suite-id setting. Falls back to None (skip) for unmapped langs.
def _suite_for(language: str) -> str | None:
    table = {
        "java":       settings.CODEQL_SECURITY_SUITE_JAVA,
        "kotlin":     settings.CODEQL_SECURITY_SUITE_JAVA,   # CodeQL bundles
        "python":     settings.CODEQL_SECURITY_SUITE_PYTHON,
        "javascript": settings.CODEQL_SECURITY_SUITE_JAVASCRIPT,
        "typescript": settings.CODEQL_SECURITY_SUITE_JAVASCRIPT,
        "go":         settings.CODEQL_SECURITY_SUITE_GO,
        "csharp":     settings.CODEQL_SECURITY_SUITE_CSHARP,
        "ruby":       settings.CODEQL_SECURITY_SUITE_RUBY,
    }
    return table.get(language)


class CodeQLEngine:
    """Run CodeQL's security suite per detected language; emit findings.

    Constructor knobs (mostly for tests):
      - languages:  explicit language list; if None, auto-detected
      - builder:    shared CodeQLDatabaseBuilder (default: singleton)
      - runner:     subprocess runner
      - optional:   if True, missing codeql binary → 'skipped', not error
    """

    engine_name = ENGINE_NAME   # unified identity (findings.engine == scan_engine_runs)

    def __init__(
        self,
        *,
        languages: list[str] | None = None,
        builder: CodeQLDatabaseBuilder | None = None,
        query_timeout_seconds: int | None = None,
        runner: SubprocessRunner | None = None,
        optional: bool | None = None,
        binary: str | None = None,
    ) -> None:
        self._languages = languages
        self._builder = builder or default_builder()
        self._query_timeout = float(
            query_timeout_seconds or settings.CODEQL_QUERY_TIMEOUT_SECONDS
        )
        self._runner = runner or default_runner
        self._optional = (
            optional if optional is not None else settings.CODEQL_OPTIONAL
        )
        self._binary = binary or settings.CODEQL_BINARY

    async def scan(
        self, code_root: Path, *, service_name: str, sha: str | None = None, **_kw,
    ) -> ScanResult:
        languages = self._resolve_languages(code_root)
        if not languages:
            return ScanResult(
                status="skipped", findings=[],
                message="no codeql-supported language detected",
            )

        logger.info(
            "codeql scan starting: service=%s languages=%s code_root=%s",
            service_name, languages, code_root,
        )

        all_findings: list[FindingInput] = []
        first_failure: ScanResult | None = None

        for language in languages:
            suite = _suite_for(language)
            if not suite:
                logger.debug(
                    "codeql: no security suite configured for %s — skipping",
                    language,
                )
                continue

            per_lang = await self._scan_language(
                code_root, language=language, suite=suite,
                service_name=service_name,
            )

            if per_lang.status == "ok":
                all_findings.extend(per_lang.findings)
                continue

            # Record the first non-ok per-language result; keep iterating in
            # case another language succeeds.
            if first_failure is None:
                first_failure = per_lang

        if not all_findings and first_failure is not None:
            # Every supported language failed — surface its exact status so
            # the orchestrator can distinguish timeout / engine_error / skipped.
            return first_failure

        logger.info(
            "codeql scan done: service=%s findings=%d",
            service_name, len(all_findings),
        )
        return ScanResult(status="ok", findings=all_findings)

    # ── per-language ────────────────────────────────────────────────

    def _resolve_languages(self, code_root: Path) -> list[str]:
        if self._languages is not None:
            return [lang for lang in self._languages if is_codeql_supported(lang)]
        detection = detect_languages(code_root)
        # DetectionResult.languages is a tuple[LanguageStats, ...]; pull
        # the .language tag off each. (Earlier code used .detected, which
        # never existed — caught by the smoke test.)
        return [
            stats.language for stats in detection.languages
            if is_codeql_supported(stats.language)
        ]

    async def _scan_language(
        self,
        code_root: Path,
        *,
        language: str,
        suite: str,
        service_name: str,
    ) -> ScanResult:
        """Build (or reuse) DB for `language` and analyze with `suite`."""
        db_path = await self._builder.ensure(code_root, language)
        if db_path is None:
            return ScanResult(
                status="skipped", findings=[],
                message=f"codeql DB not available for {language}",
            )

        # `codeql database analyze` writes SARIF to a path; we use a temp file
        # rather than --output=- because some bundles refuse stdout for SARIF.
        with tempfile.NamedTemporaryFile(
            prefix="codeql-sarif-", suffix=".sarif", delete=False,
        ) as sarif_tmp:
            sarif_path = Path(sarif_tmp.name)

        try:
            argv = [
                self._binary, "database", "analyze",
                str(db_path),
                suite,
                "--format=sarifv2.1.0",
                f"--output={sarif_path}",
                "--quiet",
                "--no-rerun",
                *codeql_ram_args(),
            ]
            logger.info(
                "codeql: running suite %s on %s (lang=%s)",
                suite, db_path, language,
            )
            try:
                result = await self._runner(argv, self._query_timeout)
            except asyncio.TimeoutError:
                return ScanResult(
                    status="timeout", findings=[],
                    message=f"codeql analyze ({language}) exceeded "
                            f"{self._query_timeout}s",
                )
            except FileNotFoundError:
                level = logger.warning if self._optional else logger.error
                level("codeql binary not found at %r", self._binary)
                return ScanResult(
                    status="skipped", findings=[],
                    message=f"binary {self._binary!r} not found",
                )

            if result.returncode != 0:
                stderr_text = result.stderr.decode("utf-8", errors="replace")
                logger.error(
                    "codeql analyze (%s) failed rc=%d stderr=%s",
                    language, result.returncode, stderr_text[:500],
                )
                return ScanResult(
                    status="engine_error", findings=[],
                    message=f"exit {result.returncode}: {stderr_text[:200]}",
                )

            try:
                sarif_payload = json.loads(sarif_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                logger.exception(
                    "codeql (%s): could not read SARIF at %s: %s",
                    language, sarif_path, exc,
                )
                return ScanResult(
                    status="engine_error", findings=[],
                    message=f"malformed SARIF: {exc}",
                )

            findings = _parse_sarif(
                sarif_payload, service_name=service_name, code_root=code_root,
            )
            return ScanResult(status="ok", findings=findings)
        finally:
            try:
                sarif_path.unlink()
            except OSError:
                pass


# ── SARIF parsing ────────────────────────────────────────────────────


# SARIF severity vocabulary (`security-severity` is a 0–10 string; `level`
# is one of error/warning/note/none). Map to our HIGH/MEDIUM/LOW/INFO.
_LEVEL_TO_SEVERITY = {
    "error":   "HIGH",
    "warning": "MEDIUM",
    "note":    "LOW",
    "none":    "INFO",
}

_RE_CWE = re.compile(r"CWE-\d+")


def _parse_sarif(
    payload: dict, *, service_name: str, code_root: Path,
    engine_name: str = ENGINE_NAME,
) -> list[FindingInput]:
    """Map SARIF runs[].results[] to FindingInput rows.

    SARIF spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/sarif-v2.1.0-cs01.html

    We pull:
      - rule_id      ← result.ruleId
      - severity     ← rule.properties.security-severity (preferred) → level
      - file_path    ← first location uri (normalized to be repo-relative)
      - line_number  ← first location startLine
      - message      ← result.message.text
      - cwe_id       ← rule.properties.tags (e.g. "external/cwe/cwe-89")
    """
    findings: list[FindingInput] = []
    for run in payload.get("runs", []):
        # Build a rule-id → rule object index so we can look up severity/tags.
        rule_index: dict[str, dict] = {}
        driver = (run.get("tool") or {}).get("driver") or {}
        for rule in driver.get("rules", []) or []:
            rid = rule.get("id")
            if rid:
                rule_index[rid] = rule

        for r in run.get("results", []):
            try:
                rule_id = r.get("ruleId") or "unknown"
                rule_meta = rule_index.get(rule_id) or {}
                rule_props = rule_meta.get("properties") or {}

                severity = _severity_from(r, rule_props)
                file_path, line = _primary_location(r, code_root)
                message = (r.get("message") or {}).get("text")
                cwe = _first_cwe_from_tags(rule_props.get("tags") or [])

                findings.append(FindingInput(
                    service_name=service_name,
                    engine=engine_name,
                    rule_id=rule_id,
                    severity=severity,
                    file_path=file_path,
                    line_number=line,
                    message=message,
                    cwe_id=cwe,
                    cve_id=None,
                    raw_output=r,
                ))
            except Exception as exc:
                logger.warning("codeql: skipped malformed SARIF result: %s", exc)
                continue
    return findings


def _severity_from(result: dict, rule_props: dict) -> str:
    """Prefer the numeric `security-severity` (0–10) carried by CodeQL
    security rules; fall back to SARIF `level`.

    Cutoffs follow GitHub Code Scanning's published mapping
    (https://docs.github.com/en/code-security/code-scanning/managing-code-scanning-alerts):
      9.0+  → CRITICAL
      7.0+  → HIGH
      4.0+  → MEDIUM
      <4.0  → LOW
    """
    raw = rule_props.get("security-severity")
    if raw is not None:
        try:
            score = float(raw)
            if score >= 9.0:
                return "CRITICAL"
            if score >= 7.0:
                return "HIGH"
            if score >= 4.0:
                return "MEDIUM"
            return "LOW"
        except (TypeError, ValueError):
            pass
    level = (result.get("level") or "warning").lower()
    return _LEVEL_TO_SEVERITY.get(level, "MEDIUM")


def _primary_location(
    result: dict, code_root: Path
) -> tuple[str | None, int | None]:
    """Take the FIRST physicalLocation; remaining ones are kept in raw_output
    so post-processing can surface multi-location findings later."""
    locations = result.get("locations") or []
    if not locations:
        return None, None
    phys = (locations[0].get("physicalLocation") or {})
    artifact = phys.get("artifactLocation") or {}
    region = phys.get("region") or {}
    uri = artifact.get("uri")
    file_path = _normalize_path(uri, code_root) if uri else None
    line = region.get("startLine")
    try:
        line_int = int(line) if line is not None else None
    except (TypeError, ValueError):
        line_int = None
    return file_path, line_int


def _normalize_path(raw_path: str, code_root: Path) -> str:
    p = Path(raw_path)
    if p.is_absolute():
        try:
            return p.relative_to(code_root.resolve()).as_posix()
        except ValueError:
            return p.as_posix()
    return p.as_posix()


def _first_cwe_from_tags(tags: list) -> str | None:
    """SARIF tags often carry CWE as `external/cwe/cwe-89` — normalize to
    `CWE-89`. Returns the first match (rules may carry several)."""
    for tag in tags:
        if not isinstance(tag, str):
            continue
        m = _RE_CWE.search(tag.upper().replace("CWE/CWE-", "CWE-"))
        if m:
            return m.group(0)
    return None
