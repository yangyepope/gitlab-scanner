"""Java build runner — compile sources to bytecode for SpotBugs / future SCA.

Mirrors the shape of `CodeQLDatabaseBuilder` but for Java compilation
rather than CodeQL database creation. Detects pom.xml / build.gradle*,
invokes the right tool (`mvn` or `./gradlew`), and returns the classes
directory the compiler emitted.

Design follows ADR-0015 §5's "shared build artifact" pattern — any
future engine that wants bytecode (SCA, dependency resolvers, …) goes
through this single runner so we never compile the same code twice.

Failure modes (mirroring CodeQL):
  - No pom.xml / build.gradle*    → returns None (engine should mark `skipped`)
  - mvn / gradle binary missing   → returns None + warning log
  - Compile fails (rc != 0)        → returns None + error log
  - Timeout exceeded              → returns None + warning log

The build is cached per code_root: the first caller pays the wall-clock
cost; subsequent calls re-use the same `target/classes` directory.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from app.core.config import settings

from ._base import SubprocessRunner, default_runner

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class BuildLayout:
    """Where the build wrote its artifacts."""

    classes_dir: Path
    tool: str   # "maven" | "gradle"


# Where each build tool emits its main compile output. We pick the
# FIRST existing match (Gradle has two common shapes: with and without
# the language sub-dir).
_GRADLE_CLASSES_CANDIDATES = (
    "build/classes/java/main",
    "build/classes/kotlin/main",
    "build/classes",
)
_MAVEN_CLASSES_REL = "target/classes"


# Maven Reactor Summary lines look like:
#   [INFO] tenant-manager 1.0.0-SNAPSHOT ........ FAILURE [  0.025 s]
#   [INFO] common-core 1.0.0-SNAPSHOT ........... SUCCESS [01:05 min]
_REACTOR_LINE = re.compile(
    r"^\[INFO\]\s+(?P<module>\S.*?)\s+\.+\s+(?P<status>SUCCESS|FAILURE|SKIPPED)\b",
    re.MULTILINE,
)
# First `[ERROR] Failed to execute goal ... on project X` block in the
# output tells us WHY the first module failed. One line is enough for
# the high-level summary.
_FAIL_REASON = re.compile(
    r"\[ERROR\]\s+Failed to execute goal[^\n]*?on project\s+(?P<module>\S+)[^\n]*\n"
    r"\[ERROR\]\s+(?P<reason>[^\n]+)",
)


def _summarize_maven_reactor(stdout_text: str) -> str:
    """Turn a 200-line mvn ERROR dump into one readable sentence.
    Falls back gracefully if the reactor summary isn't present
    (e.g. Maven crashed before reaching it).
    """
    by_status: Counter[str] = Counter()
    failures: list[str] = []
    for match in _REACTOR_LINE.finditer(stdout_text):
        status = match.group("status")
        by_status[status] += 1
        if status == "FAILURE":
            failures.append(match.group("module"))
    if not by_status:
        return "no Maven reactor summary in output (mvn may have crashed early)"
    parts = [
        f"{n} {s.lower()}" for s, n in (
            ("SUCCESS", by_status.get("SUCCESS", 0)),
            ("FAILURE", by_status.get("FAILURE", 0)),
            ("SKIPPED", by_status.get("SKIPPED", 0)),
        ) if n
    ]
    summary = f"reactor: {', '.join(parts)}"
    if failures:
        reason_match = _FAIL_REASON.search(stdout_text)
        reason = (
            reason_match.group("reason").strip() if reason_match
            else "(see DEBUG log)"
        )
        listed = ", ".join(failures[:3])
        if len(failures) > 3:
            listed += f", +{len(failures) - 3} more"
        summary += f"; failed: {listed}; first reason: {reason}"
    return summary


def _detect_tool(code_root: Path) -> str | None:
    """Return 'maven' / 'gradle' / None based on build files at code_root."""
    if (code_root / "pom.xml").is_file():
        return "maven"
    if any((code_root / name).is_file() for name in (
        "build.gradle", "build.gradle.kts", "settings.gradle",
        "settings.gradle.kts",
    )):
        return "gradle"
    return None


def _find_classes_dir(code_root: Path, tool: str) -> Path | None:
    """Best-effort: locate the freshly-built classes directory.

    Single-module project: `<root>/target/classes/` exists directly.
    Multi-module Maven: each sub-module has its own `target/classes`;
    the parent has none. We walk a few levels to find ANY produced
    classes directory and return its parent (so SpotBugs can scan
    upward) — depth-bounded so we don't pathologically rglob huge trees.
    """
    if tool == "maven":
        # Direct hit at root (single-module project)
        candidate = code_root / _MAVEN_CLASSES_REL
        if candidate.is_dir():
            return candidate
        # Multi-module: search 1-3 levels deep for target/classes
        for depth_pattern in ("*/target/classes",
                              "*/*/target/classes",
                              "*/*/*/target/classes"):
            matches = list(code_root.glob(depth_pattern))
            if matches:
                # Return the code_root itself — SpotBugs will be
                # invoked with -auxclasspath / recursive scanning at
                # the higher level. Return the first match's grand-
                # grand-parent (the module root) for simplicity.
                # Actually: returning the FIRST target/classes is the
                # safest single-dir for SpotBugs to scan. Multi-module
                # full-coverage is a Phase 2 improvement.
                return matches[0]
        return None
    # Gradle: check the multiple common shapes
    for rel in _GRADLE_CLASSES_CANDIDATES:
        candidate = code_root / rel
        if candidate.is_dir():
            return candidate
    # Multi-project Gradle: each subproject has build/classes/java/main
    for depth_pattern in ("*/build/classes/java/main",
                          "*/*/build/classes/java/main"):
        matches = list(code_root.glob(depth_pattern))
        if matches:
            return matches[0]
    return None


class JavaBuildRunner:
    """Compile a Java service's main sources, return the classes dir.

    Constructor knobs:
      - build_timeout_seconds:   compile timeout (default settings.JAVA_BUILD_TIMEOUT)
      - optional:                missing tool → warning vs error
      - maven_binary / gradle_binary: override CLI names (tests)
      - runner:                  injected subprocess runner (tests pass stub)
      - extra_maven_args / extra_gradle_args: tail extra args for tuning
    """

    def __init__(
        self,
        *,
        build_timeout_seconds: int | None = None,
        optional: bool | None = None,
        maven_binary: str | None = None,
        gradle_binary: str | None = None,
        runner: SubprocessRunner | None = None,
    ) -> None:
        self._build_timeout = float(
            build_timeout_seconds or settings.JAVA_BUILD_TIMEOUT_SECONDS
        )
        self._optional = (
            optional if optional is not None else settings.JAVA_BUILD_OPTIONAL
        )
        self._maven = maven_binary or settings.JAVA_BUILD_MAVEN_BINARY
        self._gradle = gradle_binary or settings.JAVA_BUILD_GRADLE_BINARY
        self._runner = runner or default_runner
        # Lock to prevent two parallel calls for the same code_root from
        # both shelling out a compile.
        self._locks: dict[str, asyncio.Lock] = {}

    async def ensure(self, code_root: Path) -> BuildLayout | None:
        """Compile `code_root` (if needed) and return where the classes are.

        Returns None if:
          - no build file detected
          - build tool not on PATH
          - compile failed or timed out
        """
        tool = _detect_tool(code_root)
        if tool is None:
            logger.debug(
                "java build: no pom.xml / build.gradle at %s — skipping",
                code_root,
            )
            return None

        key = hashlib.sha256(
            str(code_root.resolve()).encode("utf-8")
        ).hexdigest()
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            # Re-use existing artifacts when present — assume invariant:
            # source on disk matches previously-compiled output.
            existing = _find_classes_dir(code_root, tool)
            if existing is not None:
                return BuildLayout(classes_dir=existing, tool=tool)
            return await self._build(code_root, tool)

    async def _build(
        self, code_root: Path, tool: str
    ) -> BuildLayout | None:
        argv = self._build_argv(code_root, tool)
        if argv is None:
            return None

        logger.info(
            "java build: invoking %s on %s (tool=%s)",
            argv[0], code_root, tool,
        )
        try:
            result = await self._runner(argv, self._build_timeout)
        except asyncio.TimeoutError:
            logger.warning(
                "java build: %s exceeded %ds at %s — skipping",
                tool, self._build_timeout, code_root,
            )
            return None
        except FileNotFoundError:
            level = logger.warning if self._optional else logger.error
            level(
                "java build: %s binary not found (looked for %r) — skipping",
                tool, argv[0],
            )
            return None

        # `-fae` / `--continue` make multi-module builds attempt every
        # module even when one fails (e.g. internal SNAPSHOT dep not in
        # the local Maven repo). Non-zero exit no longer means "nothing
        # compiled" — check for ANY produced classes before giving up.
        partial_failure = result.returncode != 0
        if partial_failure:
            stdout_text = result.stdout.decode("utf-8", errors="replace")
            summary = _summarize_maven_reactor(stdout_text)
            logger.warning(
                "java build: %s reported partial failure rc=%d — %s",
                tool, result.returncode, summary,
            )
            # Full mvn output (often 100+ lines of [ERROR] context) only
            # at DEBUG — operators who want the raw trace can set
            # LOG_LEVEL=DEBUG. Default INFO logs stay readable.
            logger.debug("java build stdout: %s", stdout_text)
            stderr_text = result.stderr.decode("utf-8", errors="replace")
            if stderr_text.strip():
                logger.debug("java build stderr: %s", stderr_text)

        classes_dir = _find_classes_dir(code_root, tool)
        if classes_dir is None:
            verb = "failed (no classes produced)" if partial_failure \
                else "reported success but no classes dir found"
            logger.warning(
                "java build: %s %s under %s — skipping",
                tool, verb, code_root,
            )
            return None
        if partial_failure:
            logger.info(
                "java build: %s partial — found classes at %s "
                "(some modules likely skipped due to compile errors; "
                "SpotBugs will scan what was produced)",
                tool, classes_dir,
            )
        return BuildLayout(classes_dir=classes_dir, tool=tool)

    def _build_argv(
        self, code_root: Path, tool: str
    ) -> list[str] | None:
        """Construct the argv invocation for a given build tool.

        Both invocations:
          - skip test compilation
          - skip noisy hooks (checkstyle, pmd, license, enforcer, spotbugs)
          - keep daemon off (gradle) so we don't leak processes
          - continue past failed modules (`-fae` / `--continue`) — in
            enterprise multi-module projects, internal-only SNAPSHOT
            deps in one module shouldn't stop compilation of the rest.
            SpotBugs then scans whatever `target/classes` got produced.

        Maven uses `install` (not `compile`) so each scanned project
        deposits its parent pom + jars into the shared `~/.m2` cache
        (the `maven-cache` docker volume). Subsequent scans of
        dependent projects can then resolve the parent pom — solves
        the cross-repo dependency case where repo-B's parent is repo-A.
        """
        if tool == "maven":
            return [
                self._maven, "-B", "-f", str(code_root / "pom.xml"),
                "-DskipTests",
                "-Dcheckstyle.skip=true", "-Dpmd.skip=true",
                "-Dspotbugs.skip=true", "-Denforcer.skip=true",
                "-Dlicense.skip=true", "-Drat.skip=true",
                "-fae",      # fail at end — keep building other modules
                "install",   # populate ~/.m2 for subsequent scans of dependents
            ]
        if tool == "gradle":
            # Prefer ./gradlew if it's executable; fall back to system gradle.
            wrapper = code_root / "gradlew"
            binary = str(wrapper) if wrapper.is_file() else self._gradle
            return [
                binary, "--no-daemon", "--quiet",
                "--continue",          # gradle's equivalent of -fae
                "-p", str(code_root),
                "-x", "test", "compileJava",
            ]
        return None


# ── Process-global singleton ────────────────────────────────────────


_default_runner: JavaBuildRunner | None = None


def default_java_builder() -> JavaBuildRunner:
    """Process-global builder. Multiple consumers (SpotBugs, future SCA)
    share it so concurrent ensure() calls don't double-compile."""
    global _default_runner
    if _default_runner is None:
        _default_runner = JavaBuildRunner()
    return _default_runner


def reset_default_java_builder() -> None:
    """For tests — drop the singleton so the next call re-creates."""
    global _default_runner
    _default_runner = None
