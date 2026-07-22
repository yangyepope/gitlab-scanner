"""OWASP Dependency-Check engine — CVE scanner for dependency manifests.

Wraps the `dependency-check` CLI in scan mode. Dependency-Check parses
dependency manifests (pom.xml, package-lock.json, requirements.txt,
go.mod, .csproj, Gemfile.lock, ...) and reports CVEs from NVD + GHSA +
Sonatype OSS Index.

Why this complements Trivy
--------------------------
Trivy's `fs` mode already does CVE scanning, but its detector coverage
varies by ecosystem. OWASP DC has stronger Java/Maven coverage (NVD CPE
matching + Sonatype OSS Index) and uses a different evidence-collection
strategy that often catches CVEs Trivy misses. Cross-engine
corroboration (ADR-0016) merges agreed hits into HIGH groups.

NVD sync (ADR-0018)
-------------------
DC includes its own NVD sync mechanism. On each `--scan` it:
  1. Checks the local NVD DB cache (--data <dir>) freshness.
  2. If older than the 4-hour update window, pulls incremental updates
     from NIST. With an NVD API key, this is ~30s; without, the FIRST
     sync takes 4+ hours due to NIST rate limiting.
  3. Runs the actual analyze.

The data dir is persisted via the docker named volume `dc-data` so the
sync amortizes across container restarts.

Failure modes (failure-isolated per ADR-0012 §5):
  - DC binary missing  → 'skipped' (DEPENDENCY_CHECK_OPTIONAL=True default)
  - Timeout            → 'timeout' (default 1800s — DC + NVD sync can be slow)
  - Non-zero exit      → 'engine_error'
  - Malformed SARIF    → 'engine_error'
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import tempfile
from pathlib import Path

from app.core.config import settings
from app.services.findings import FindingInput

from ._base import ScanResult, SubprocessRunner, default_runner
from .codeql import _parse_sarif

logger = logging.getLogger(__name__)

ENGINE_NAME = "dependency_check"

# JVM tools default to ASCII for file.encoding when the container's
# locale is "C" (python:3.13-slim ships no UTF-8 locale). DC's Ant
# directory scanner then crashes with InvalidPathException on any
# non-ASCII filename (e.g. Chinese .md docs in enterprise repos),
# exits without writing SARIF → engine reports 0 findings.
# Force UTF-8 explicitly so the file walk completes.
_UTF8_ENV = {
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "JAVA_TOOL_OPTIONS": "-Dfile.encoding=UTF-8",
}


def _maven_local_repo() -> Path | None:
    """Default Maven local repository per Maven's convention.
    Returns None if it doesn't exist on disk yet (no prior mvn build)."""
    path = Path(os.path.expanduser("~/.m2/repository"))
    return path if path.is_dir() else None


class DependencyCheckEngine:
    """Run OWASP Dependency-Check against a code root; emit CVE findings."""

    engine_name = ENGINE_NAME   # unified identity (findings.engine == scan_engine_runs)

    def __init__(
        self,
        *,
        binary: str | None = None,
        data_dir: str | None = None,
        nvd_api_key: str | None = None,
        timeout_seconds: int | None = None,
        optional: bool | None = None,
        runner: SubprocessRunner | None = None,
    ) -> None:
        self._binary = binary or settings.DEPENDENCY_CHECK_BINARY
        self._data_dir = data_dir or settings.DEPENDENCY_CHECK_DATA_DIR
        # API key: prefer constructor arg, then settings, then None.
        # Settings reads it from the .env file at process start.
        self._nvd_api_key = (
            nvd_api_key if nvd_api_key is not None
            else settings.DEPENDENCY_CHECK_NVD_API_KEY
        )
        self._timeout = float(
            timeout_seconds or settings.DEPENDENCY_CHECK_TIMEOUT_SECONDS
        )
        self._optional = (
            optional if optional is not None
            else settings.DEPENDENCY_CHECK_OPTIONAL
        )
        self._runner = runner or default_runner

    async def scan(
        self, code_root: Path, *, service_name: str, sha: str | None = None, **_kw,
    ) -> ScanResult:
        # Quick guard: if no dependency manifest is present at all,
        # DC would produce 0 findings anyway. Skip to save the NVD
        # sync wall-time.
        if not _has_any_manifest(code_root):
            return ScanResult(
                status="skipped", findings=[],
                message="no dependency manifest detected "
                        "(pom.xml/package-lock.json/requirements.txt/go.mod/...)",
            )

        # SARIF goes to a tempfile because DC's `--out -` writes a
        # full HTML report directory, not stdout.
        with tempfile.TemporaryDirectory(prefix="dc-out-") as out_dir:
            sarif_path = Path(out_dir) / "dependency-check-report.sarif"
            argv = self._build_argv(code_root, sarif_path)

            logger.info(
                "dependency-check scan starting: service=%s code_root=%s "
                "data_dir=%s nvd_key=%s",
                service_name, code_root, self._data_dir,
                "set" if self._nvd_api_key else "not set",
            )

            try:
                result = await self._runner(
                    argv, self._timeout, env={**os.environ, **_UTF8_ENV},
                )
            except asyncio.TimeoutError:
                return ScanResult(
                    status="timeout", findings=[],
                    message=f"dependency-check exceeded {self._timeout}s "
                            f"(NVD sync may be slow without an API key)",
                )
            except FileNotFoundError:
                level = logger.warning if self._optional else logger.error
                level(
                    "dependency-check binary not found at %r — skipping",
                    self._binary,
                )
                return ScanResult(
                    status="skipped", findings=[],
                    message=f"binary {self._binary!r} not found",
                )

            if result.returncode != 0:
                stderr_text = result.stderr.decode("utf-8", errors="replace")
                stdout_text = result.stdout.decode("utf-8", errors="replace")
                # DC writes real errors to stdout (not stderr) — same
                # quirk as Maven. stderr usually only carries the
                # "Picked up JAVA_TOOL_OPTIONS" notice.
                logger.error(
                    "dependency-check failed: service=%s rc=%d "
                    "stderr=%s stdout(tail)=%s",
                    service_name, result.returncode,
                    stderr_text[:500], stdout_text[-2000:],
                )
                return ScanResult(
                    status="engine_error", findings=[],
                    message=f"exit {result.returncode}: "
                            f"{(stderr_text or stdout_text[-500:])[:200]}",
                )

            if not sarif_path.is_file():
                # DC writes SARIF only when findings exist OR when
                # asked explicitly. The 0-finding case (no vulnerable
                # deps) is valid success.
                logger.info(
                    "dependency-check scan done: service=%s findings=0",
                    service_name,
                )
                return ScanResult(status="ok", findings=[])

            try:
                sarif_payload = json.loads(
                    sarif_path.read_text(encoding="utf-8")
                )
            except (OSError, json.JSONDecodeError) as exc:
                logger.exception(
                    "dependency-check: could not read SARIF at %s: %s",
                    sarif_path, exc,
                )
                return ScanResult(
                    status="engine_error", findings=[],
                    message=f"malformed SARIF: {exc}",
                )

            findings = _parse_sarif(
                sarif_payload, service_name=service_name,
                code_root=code_root, engine_name=ENGINE_NAME,
            )
            logger.info(
                "dependency-check scan done: service=%s findings=%d",
                service_name, len(findings),
            )
            return ScanResult(status="ok", findings=findings)

    # ── argv construction ──────────────────────────────────────────

    def _build_argv(self, code_root: Path, sarif_path: Path) -> list[str]:
        scan_paths = [str(code_root)]
        # DC's CLI cannot resolve Maven <parent> inheritance or
        # ${property} placeholders in pom.xml — for enterprise multi-
        # module projects it walks the source tree and reports 0 deps.
        # Workaround: also scan the local Maven repo, which holds the
        # resolved jars (mvn install populates it during the build).
        # Caveat: ~/.m2 is shared across all scanned projects in our
        # docker volume, so findings may include deps from other
        # recently-scanned projects. Cross-engine corroboration with
        # Trivy (which IS project-scoped) catches the real overlap.
        # TODO: switch to the dependency-check-maven plugin for per-
        # project accuracy (runs inside mvn → full dep resolution).
        if (code_root / "pom.xml").is_file():
            m2 = _maven_local_repo()
            if m2 is not None:
                scan_paths.append(str(m2))

        argv = [self._binary]
        for path in scan_paths:
            argv += ["--scan", path]
        argv += [
            "--format", "SARIF",
            "--out", str(sarif_path.parent),
            "--data", self._data_dir,
            # `--project` is required by DC's CLI even though we don't
            # use the project name. Reuse the code_root basename.
            "--project", code_root.name or "scanner-project",
            "--prettyPrint",
            # Disable yarn audit — DC otherwise reaches out to yarn
            # registry for each lock file, which is slow and noisy.
            "--disableYarnAudit",
            # Skip NVD update on every scan. NVD API is unreliable
            # (we observed 8+ retries for a single sync → rc=13 after
            # exhausting retries). Operators should run a separate
            # daily sync job. The dc-data docker volume persists the
            # NVD DB across scans, so analysis still has CVE data.
            "--noupdate",
            # Quieter logs (DC is noisy by default with progress).
            "--log", "/dev/null",
        ]
        if self._nvd_api_key:
            argv += ["--nvdApiKey", self._nvd_api_key]
        return argv


# ── manifest detection ──────────────────────────────────────────────


# Filenames that mark a project supported by DC. List intentionally
# kept short — DC actually scans many more (e.g. Nuget, CocoaPods,
# Gradle), but these cover the ecosystems our extractors handle and
# avoid false-positive triggering on every directory with a `*.json`.
_MANIFEST_FILES = {
    "pom.xml",
    "build.gradle", "build.gradle.kts",
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "requirements.txt", "Pipfile", "Pipfile.lock",
    "pyproject.toml", "setup.py", "poetry.lock",
    "go.mod", "go.sum",
    "Gemfile", "Gemfile.lock",
    "composer.json", "composer.lock",
    "Cargo.toml", "Cargo.lock",
}


def _has_any_manifest(code_root: Path) -> bool:
    """Cheap walk — return True as soon as a known manifest is found.

    Bounded to ~5000 files to avoid pathological cases (huge monorepos
    without any deps file would otherwise scan every file).
    """
    if not code_root.exists() or not code_root.is_dir():
        return False
    seen = 0
    for p in code_root.rglob("*"):
        if seen >= 5000:
            break
        if p.name in _MANIFEST_FILES and p.is_file():
            return True
        seen += 1
    return False
