"""SpotBugs (+ Find-Sec-Bugs) engine — Java bytecode SAST.

SpotBugs analyzes compiled `.class` files for bug patterns; the
Find-Sec-Bugs plugin adds taint-flow detectors for security issues
(SQLi/XSS/SSRF/etc.) that source-pattern engines like Semgrep miss.

Flow:
  1. `JavaBuildRunner.ensure(code_root)` returns the classes directory
     (after compiling on first call, cached afterward).
  2. Spawn SpotBugs CLI with `-sarif=<out>` and the Find-Sec-Bugs
     plugin attached.
  3. Reuse `codeql._parse_sarif` for SARIF → FindingInput conversion.

Failure modes (failure-isolated per ADR-0012 §5):
  - No Java project (no pom.xml / build.gradle) → `skipped`
  - Compile failed                              → `skipped` (build runner logs)
  - SpotBugs binary missing                     → `skipped`
  - SARIF malformed                             → `engine_error`
  - Timeout / non-zero exit                     → `timeout` / `engine_error`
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
from .codeql import _parse_sarif
from .java_build import JavaBuildRunner, default_java_builder

logger = logging.getLogger(__name__)

ENGINE_NAME = "spotbugs"


class SpotBugsEngine:
    """Run SpotBugs + Find-Sec-Bugs over a Java project's compiled output."""

    engine_name = ENGINE_NAME   # unified identity (findings.engine == scan_engine_runs)

    def __init__(
        self,
        *,
        build_runner: JavaBuildRunner | None = None,
        binary: str | None = None,
        plugin_jar: str | None = None,
        timeout_seconds: int | None = None,
        effort: str | None = None,
        optional: bool | None = None,
        runner: SubprocessRunner | None = None,
    ) -> None:
        self._build = build_runner or default_java_builder()
        self._binary = binary or settings.SPOTBUGS_BINARY
        self._plugin_jar = plugin_jar if plugin_jar is not None \
            else settings.SPOTBUGS_FINDSECBUGS_JAR
        self._timeout = float(
            timeout_seconds or settings.SPOTBUGS_TIMEOUT_SECONDS
        )
        self._effort = effort or settings.SPOTBUGS_EFFORT
        self._optional = (
            optional if optional is not None else settings.SPOTBUGS_OPTIONAL
        )
        self._runner = runner or default_runner

    async def scan(
        self, code_root: Path, *, service_name: str, sha: str | None = None, **_kw,
    ) -> ScanResult:
        # ── 1. Compile (or reuse cached classes) ────────────────────
        layout = await self._build.ensure(code_root)
        if layout is None:
            return ScanResult(
                status="skipped", findings=[],
                message="java build not available (no pom.xml/gradle, "
                        "compile failed, or tool missing)",
            )

        logger.info(
            "spotbugs scan starting: service=%s classes_dir=%s tool=%s",
            service_name, layout.classes_dir, layout.tool,
        )

        # ── 2. Run SpotBugs CLI → SARIF ────────────────────────────
        with tempfile.NamedTemporaryFile(
            prefix="spotbugs-sarif-", suffix=".sarif", delete=False,
        ) as sarif_tmp:
            sarif_path = Path(sarif_tmp.name)

        try:
            argv = self._build_argv(layout.classes_dir, sarif_path)
            try:
                result = await self._runner(argv, self._timeout)
            except asyncio.TimeoutError:
                return ScanResult(
                    status="timeout", findings=[],
                    message=f"spotbugs exceeded {self._timeout}s",
                )
            except FileNotFoundError:
                level = logger.warning if self._optional else logger.error
                level(
                    "spotbugs binary not found at %r — engine will be skipped",
                    self._binary,
                )
                return ScanResult(
                    status="skipped", findings=[],
                    message=f"binary {self._binary!r} not found",
                )

            if result.returncode != 0:
                stderr_text = result.stderr.decode("utf-8", errors="replace")
                logger.error(
                    "spotbugs failed: service=%s rc=%d stderr=%s",
                    service_name, result.returncode, stderr_text[:500],
                )
                return ScanResult(
                    status="engine_error", findings=[],
                    message=f"exit {result.returncode}: {stderr_text[:200]}",
                )

            try:
                sarif_payload = json.loads(sarif_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                logger.exception(
                    "spotbugs: could not read SARIF at %s: %s",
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
            findings = _resolve_package_paths(findings, code_root)
            logger.info(
                "spotbugs scan done: service=%s findings=%d",
                service_name, len(findings),
            )
            return ScanResult(status="ok", findings=findings)

        finally:
            try:
                sarif_path.unlink()
            except OSError:
                pass

    # ── argv construction ──────────────────────────────────────────

    def _build_argv(
        self, classes_dir: Path, sarif_path: Path,
    ) -> list[str]:
        argv = [
            self._binary,
            "-textui",
            "-effort:" + self._effort,
            "-sarif=" + str(sarif_path),
            "-quiet",
            "-nested:false",
        ]
        if self._plugin_jar:
            argv += ["-pluginList", self._plugin_jar]
        # Source path widens the file_path resolution SpotBugs writes
        # into SARIF; without it, paths come out as bare class names.
        argv.append(str(classes_dir))
        return argv


def _resolve_package_paths(
    findings: list[FindingInput], code_root: Path,
) -> list[FindingInput]:
    """Rewrite SpotBugs' package-style paths to repo-relative ones — FIX-002.

    SpotBugs analyzes bytecode, so its SARIF paths are package-relative
    (`com/paraview/aam/X.java`), not repo-relative
    (`common-message/src/main/java/com/paraview/aam/X.java`). Every
    downstream consumer keys on repo-relative paths — L2 interface
    attribution, corroboration signatures, and the review pass's
    reachability index — so unresolved paths silently fail to match ANY
    of them.

    Resolution: index `*.java` under code_root once, then suffix-match
    each finding's path. Exactly one candidate → rewrite; zero or
    ambiguous (same package in two modules) → keep the original, which
    stays visibly package-style rather than guessing wrong.
    """
    if not findings:
        return findings

    by_name: dict[str, list[str]] = {}
    try:
        for p in code_root.rglob("*.java"):
            rel = p.relative_to(code_root).as_posix()
            by_name.setdefault(p.name, []).append(rel)
    except OSError as exc:
        logger.warning("spotbugs: source index failed (%s) — paths kept as-is", exc)
        return findings

    for f in findings:
        if not f.file_path:
            continue
        pkg_path = f.file_path.lstrip("/")
        candidates = [
            rel for rel in by_name.get(Path(pkg_path).name, [])
            if rel.endswith("/" + pkg_path) or rel == pkg_path
        ]
        if len(candidates) == 1:
            f.file_path = candidates[0]
        elif len(candidates) > 1:
            logger.info(
                "spotbugs: ambiguous source path %s (%d candidates) — kept as-is",
                pkg_path, len(candidates),
            )
    return findings
