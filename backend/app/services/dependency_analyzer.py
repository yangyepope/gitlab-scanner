"""Pre-scan dependency analysis — detect missing internal SNAPSHOT jars.

When scanning a multi-repo project (e.g. aam-parent depends on
tap-client:1.0.0-SNAPSHOT from another GitLab repo), Maven build fails
silently and downstream engines (CodeQL, SpotBugs) get incomplete
bytecode. AI scope assembly via CodeQL call-graph is then truncated.

This module runs BEFORE engines. It:
  1. Walks `pom.xml` files under `code_root`
  2. Extracts `<dependency>` rows with `-SNAPSHOT` version
  3. Cross-checks against the local Maven repository
  4. Reports the missing ones with the consuming pom's module path

Operators see a prominent warning naming the missing artifact and
which module needs it — they can then scan the producing repo first.
This is layer 1 of the three-layer plan tracked in task #166.

Phase 1 limitations:
  - Pure XML parse, no `${property}` interpolation. Most enterprise
    poms declare versions as properties; we fall back to the literal
    version string when present.
  - We DON'T resolve parent pom inheritance. If a child pom omits the
    version, we skip that dep (DC has the same limitation).
  - We DON'T check transitive deps — only direct declarations. Maven
    Reactor expansion is out of scope.
"""
from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from xml.etree import ElementTree as ET

logger = logging.getLogger(__name__)

# Maven default namespace
_POM_NS = {"m": "http://maven.apache.org/POM/4.0.0"}

# Strip a `${prop}` placeholder
_PROP_RE = re.compile(r"^\$\{[^}]+\}$")


@dataclass(frozen=True)
class MissingSnapshot:
    """A SNAPSHOT dependency a pom declares but the local repo lacks."""

    group_id: str
    artifact_id: str
    version: str               # e.g. "1.0.0-SNAPSHOT"
    consuming_module: Path     # pom.xml relative path that needs it

    @property
    def coordinate(self) -> str:
        return f"{self.group_id}:{self.artifact_id}:{self.version}"


@dataclass
class DependencyReport:
    """Summary returned to scan.py for logging + ScanResult attachment."""

    poms_scanned: int
    missing: list[MissingSnapshot]
    skipped_unversioned: int   # deps without a resolvable version

    @property
    def has_missing(self) -> bool:
        return bool(self.missing)


def analyze_missing_snapshots(
    code_root: Path,
    *,
    maven_local_repo: Path | None = None,
) -> DependencyReport:
    """Walk code_root for pom.xml files, return SNAPSHOT deps absent
    from the local Maven repository.

    If `maven_local_repo` is None, defaults to `~/.m2/repository`. When
    that path doesn't exist (no prior maven build ever), we still
    report all SNAPSHOT deps as "missing" — operator knows which
    upstream repos to scan first.
    """
    if maven_local_repo is None:
        maven_local_repo = Path(os.path.expanduser("~/.m2/repository"))

    missing: list[MissingSnapshot] = []
    skipped = 0
    poms = list(_iter_poms(code_root))
    for pom_path in poms:
        rel_pom = pom_path.relative_to(code_root)
        for dep in _parse_snapshot_deps(pom_path):
            if dep is None:
                skipped += 1
                continue
            if not _is_jar_present(maven_local_repo, dep):
                missing.append(
                    MissingSnapshot(
                        group_id=dep[0],
                        artifact_id=dep[1],
                        version=dep[2],
                        consuming_module=rel_pom,
                    )
                )
    return DependencyReport(
        poms_scanned=len(poms),
        missing=missing,
        skipped_unversioned=skipped,
    )


def log_dependency_report(report: DependencyReport, service_name: str) -> None:
    """Emit a single human-readable WARNING per missing SNAPSHOT, plus
    a summary INFO. Operators see exactly which repos to scan first."""
    logger.info(
        "dependency analysis — service=%s poms=%d "
        "missing_snapshots=%d skipped_unversioned=%d",
        service_name, report.poms_scanned,
        len(report.missing), report.skipped_unversioned,
    )
    if not report.missing:
        return
    for miss in report.missing:
        logger.warning(
            "⚠️  missing SNAPSHOT: %s — needed by `%s` "
            "(likely from a separate repo; scan that repo first to "
            "let it populate the maven-cache volume; affected modules "
            "will compile incompletely → CodeQL/SpotBugs/AI scope "
            "limited)",
            miss.coordinate, miss.consuming_module,
        )


# ── internals ────────────────────────────────────────────────────────


def _iter_poms(code_root: Path) -> Iterable[Path]:
    """All pom.xml files under code_root, skipping build output dirs."""
    skip_dirs = {"target", "build", ".git", ".gradle", ".idea", "node_modules"}
    for pom in code_root.rglob("pom.xml"):
        if any(part in skip_dirs for part in pom.parts):
            continue
        yield pom


def _parse_snapshot_deps(pom_path: Path) -> Iterable[tuple[str, str, str] | None]:
    """Yield (groupId, artifactId, version) tuples for `<dependency>`
    rows whose version ends in `-SNAPSHOT`. Yields `None` for deps
    whose version is missing or unresolvable (parent-managed)."""
    try:
        tree = ET.parse(pom_path)
    except ET.ParseError as exc:
        logger.debug("dependency_analyzer: skipping malformed pom %s: %s",
                     pom_path, exc)
        return

    root = tree.getroot()
    # Be permissive about namespace: some poms omit it, some use the M2
    # namespace explicitly. Try both.
    dep_paths = (
        ".//m:dependencies/m:dependency",
        ".//dependencies/dependency",
    )
    deps_seen: set[tuple[str, str]] = set()
    for path in dep_paths:
        for dep in root.findall(path, _POM_NS):
            g = _child_text(dep, "groupId")
            a = _child_text(dep, "artifactId")
            v = _child_text(dep, "version")
            if not g or not a:
                continue
            if (g, a) in deps_seen:
                continue
            deps_seen.add((g, a))
            if not v:
                yield None
                continue
            if _PROP_RE.match(v):
                # `${property}` — we don't expand properties in phase 1
                yield None
                continue
            if not v.endswith("-SNAPSHOT"):
                continue
            yield (g, a, v)


def _child_text(elem: ET.Element, tag: str) -> str | None:
    """Find a direct child by local name, ignoring xmlns. Returns
    stripped text or None."""
    for child in elem:
        # Strip namespace from tag: `{ns}groupId` → `groupId`
        local = child.tag.rpartition("}")[2] or child.tag
        if local == tag:
            return (child.text or "").strip() or None
    return None


def _is_jar_present(
    maven_local_repo: Path,
    dep: tuple[str, str, str],
) -> bool:
    """Maven artifact layout:
        <repo>/<group/with/slashes>/<artifact>/<version>/<artifact>-<version>.jar
    Returns True if either the jar file or a maven-metadata-local.xml
    is present (latter covers locally-installed pom-only artifacts)."""
    group, artifact, version = dep
    artifact_dir = maven_local_repo / group.replace(".", "/") / artifact / version
    if not artifact_dir.is_dir():
        return False
    jar = artifact_dir / f"{artifact}-{version}.jar"
    pom = artifact_dir / f"{artifact}-{version}.pom"
    return jar.is_file() or pom.is_file()
