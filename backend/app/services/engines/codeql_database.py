"""Shared CodeQL database builder — ADR-0015 §5 + §14.

CodeQL's relational database is built ONCE per (code_root, language) and
queried multiple times:

  - by `CodeQLCallGraphProvider` (custom call-graph query for AI scope)
  - by `CodeQLEngine` (security suite for findings)

Both subscribers go through `CodeQLDatabaseBuilder.ensure(...)` which:
  - Computes a deterministic cache path
  - Builds the DB if missing (subprocess; 5-10 min)
  - Returns the path on success, None on failure
  - Re-uses an in-memory build lock so concurrent ensure() calls don't
    double-build

Cache layout: `<CODEQL_DB_CACHE_DIR>/<language>-<sha256(code_root)[:16]>/`

Per ADR-0015 §14, this cache is keyed by code_root path. Production
deployment can additionally clean by LRU; not yet implemented.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
from pathlib import Path

from app.core.config import settings

from ._base import SubprocessRunner, default_runner

logger = logging.getLogger(__name__)

# JVM encoding fix (see dependency_check engine for the full story):
# the container's default "C" locale makes file.encoding default to
# ASCII, and CodeQL's autobuilder (mvn) crashes on non-ASCII filenames.
_UTF8_ENV = {
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "JAVA_TOOL_OPTIONS": "-Dfile.encoding=UTF-8",
}

# Custom build command for Maven projects, mirroring java_build._build_argv:
# - skipTests + the noise-skip flags keep us fast
# - `-fae` (fail-at-end) lets multi-module builds attempt every module
#   even when one fails (e.g. internal SNAPSHOT dep missing). Without
#   this, CodeQL's default autobuild.sh dies at the first failed module
#   and produces no DB at all — observed on aam-parent with a missing
#   tap-client:1.0.0-SNAPSHOT.
# `install` (not `compile`) so the build also populates ~/.m2 with this
# project's artifacts, helping dependent projects' future builds.
_MAVEN_BUILD_CMD = (
    "mvn -B -DskipTests "
    "-Dcheckstyle.skip=true -Dpmd.skip=true "
    "-Dspotbugs.skip=true -Denforcer.skip=true "
    "-Dlicense.skip=true -Drat.skip=true "
    "-fae install"
)

# CodeQL "--language" values per detected language name. Names follow
# the project's Language Detector convention.
_LANGUAGE_TO_CODEQL: dict[str, str] = {
    "java":       "java",
    "kotlin":     "java",      # CodeQL bundles Kotlin under Java DB
    "python":     "python",
    "javascript": "javascript",
    "typescript": "javascript",
    "go":         "go",
    "csharp":     "csharp",
    "ruby":       "ruby",
}


def supported_codeql_languages() -> list[str]:
    """Languages this builder knows how to invoke CodeQL DB build for."""
    return sorted(set(_LANGUAGE_TO_CODEQL.values()))


def is_codeql_supported(language: str) -> bool:
    return language in _LANGUAGE_TO_CODEQL


def codeql_ram_args() -> list[str]:
    """`--ram=<MB>` when CODEQL_RAM_MB > 0, else [] (CodeQL auto-detect).

    Shared by DB create/analyze call sites so heap sizing is configured in
    one place (see settings.CODEQL_RAM_MB).
    """
    mb = settings.CODEQL_RAM_MB
    return [f"--ram={mb}"] if mb and mb > 0 else []


def _is_finalized(db_path: Path) -> bool:
    """A CodeQL DB is queryable only after `codeql database finalize` runs.
    The finalize step writes the QL evaluator's working files under
    `db-<lang>/`, so its presence is a reliable "this DB is complete and
    queryable" marker. `codeql-database.yml` alone is NOT enough — it's
    written early during `database create`, before finalize.
    """
    if not db_path.is_dir():
        return False
    for child in db_path.glob("db-*"):
        if child.is_dir() and any(child.iterdir()):
            return True
    return False


class CodeQLDatabaseBuilder:
    """Builds + caches CodeQL databases. Shared across engine + provider.

    Constructor knobs are mostly Settings overrides for tests; production
    code uses the default singleton via `default_builder()`.
    """

    def __init__(
        self,
        *,
        cache_dir: Path | str | None = None,
        build_timeout_seconds: int | None = None,
        binary: str | None = None,
        optional: bool | None = None,
        runner: SubprocessRunner | None = None,
    ) -> None:
        self._cache_dir = Path(cache_dir or settings.CODEQL_DB_CACHE_DIR)
        self._build_timeout = float(
            build_timeout_seconds or settings.CODEQL_BUILD_TIMEOUT_SECONDS
        )
        self._binary = binary or settings.CODEQL_BINARY
        self._optional = optional if optional is not None else settings.CODEQL_OPTIONAL
        self._runner = runner or default_runner
        # Per-(code_root, codeql_lang) async lock — prevents two callers
        # from spawning duplicate `codeql database create` for the same DB.
        self._locks: dict[tuple[str, str], asyncio.Lock] = {}

    async def ensure(
        self, code_root: Path, language: str
    ) -> Path | None:
        """Return the DB path for `(code_root, language)`, building it if
        needed. Returns None if the build fails or codeql is missing.

        Concurrent calls for the same key are serialized via lock so only
        one subprocess fires.
        """
        codeql_lang = _LANGUAGE_TO_CODEQL.get(language)
        if codeql_lang is None:
            logger.debug("CodeQL: language %r not supported", language)
            return None

        db_path = self._db_path_for(code_root, codeql_lang)
        if _is_finalized(db_path):
            return db_path

        cache_key = (str(code_root.resolve()), codeql_lang)
        lock = self._locks.setdefault(cache_key, asyncio.Lock())
        async with lock:
            # Re-check after acquiring lock — another coroutine may have built it.
            if _is_finalized(db_path):
                return db_path
            return await self._build(code_root, db_path, codeql_lang)

    def _db_path_for(self, code_root: Path, codeql_lang: str) -> Path:
        """Cache key per code_root + codeql language. Hashing the absolute
        path means moving the source tree creates a fresh DB."""
        digest = hashlib.sha256(
            str(code_root.resolve()).encode("utf-8")
        ).hexdigest()[:16]
        return self._cache_dir / f"{codeql_lang}-{digest}"

    async def _build(
        self, code_root: Path, db_path: Path, codeql_lang: str,
    ) -> Path | None:
        argv = [
            self._binary, "database", "create",
            str(db_path),
            f"--language={codeql_lang}",
            f"--source-root={code_root}",
            "--overwrite",
            "--quiet",
            *codeql_ram_args(),
        ]
        # For Java (and Kotlin, which CodeQL bundles under java), use
        # our hardened mvn invocation instead of CodeQL's default
        # autobuild.sh. autobuild.sh runs `mvn compile` without -fae,
        # which dies at the first failed module on multi-module
        # enterprise repos. With --command, CodeQL still builds the DB
        # from whatever the build produced.
        if codeql_lang == "java" and (code_root / "pom.xml").is_file():
            argv += [f"--command={_MAVEN_BUILD_CMD}"]
        logger.info(
            "CodeQL: building DB for %s (lang=%s) at %s",
            code_root, codeql_lang, db_path,
        )
        try:
            self._cache_dir.mkdir(parents=True, exist_ok=True)
            result = await self._runner(
                argv, self._build_timeout, env={**os.environ, **_UTF8_ENV},
            )
        except asyncio.TimeoutError:
            logger.warning(
                "CodeQL: DB build exceeded %ds for %s — skipping",
                self._build_timeout, code_root,
            )
            return None
        except FileNotFoundError:
            level = logger.warning if self._optional else logger.error
            level(
                "CodeQL binary not found at %r; DB build skipped",
                self._binary,
            )
            return None
        if result.returncode != 0:
            stderr_text = result.stderr.decode("utf-8", errors="replace")
            stdout_text = result.stdout.decode("utf-8", errors="replace")
            # `database create` skips its own finalize step when the
            # build command (mvn) exits non-zero. But `-fae` often lets
            # most modules compile; we can recover by finalizing the DB
            # ourselves against the partial extraction.
            logger.warning(
                "CodeQL: DB build returned rc=%d — attempting manual "
                "finalize to recover partial extraction. stderr tail: %s",
                result.returncode, stderr_text[-500:],
            )
            finalize_argv = [self._binary, "database", "finalize", str(db_path)]
            try:
                finalize_result = await self._runner(
                    finalize_argv, self._build_timeout,
                    env={**os.environ, **_UTF8_ENV},
                )
            except (asyncio.TimeoutError, FileNotFoundError):
                finalize_result = None
            if finalize_result and finalize_result.returncode == 0 \
                    and _is_finalized(db_path):
                logger.info(
                    "CodeQL: manual finalize succeeded — DB is queryable "
                    "with partial coverage (modules that failed to "
                    "compile are excluded).",
                )
                return db_path
            # Real failure — nothing extracted, no DB to query.
            logger.error(
                "CodeQL: DB build failed rc=%d; finalize recovery also "
                "failed. stdout(tail)=%s",
                result.returncode, stdout_text[-1500:],
            )
            return None
        return db_path


# ── Process-global singleton ────────────────────────────────────────


_default_builder: CodeQLDatabaseBuilder | None = None


def default_builder() -> CodeQLDatabaseBuilder:
    """Process-global builder. Multiple consumers (engine + provider)
    share it so concurrent ensure() calls don't double-build."""
    global _default_builder
    if _default_builder is None:
        _default_builder = CodeQLDatabaseBuilder()
    return _default_builder


def reset_default_builder() -> None:
    """For tests — drop the singleton so the next call re-creates."""
    global _default_builder
    _default_builder = None
