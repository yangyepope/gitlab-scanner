"""Tests for the pre-scan dependency analyzer (task #166 layer 1)."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.services.dependency_analyzer import (
    DependencyReport,
    MissingSnapshot,
    analyze_missing_snapshots,
    log_dependency_report,
)


# ── helpers ──────────────────────────────────────────────────────────


def _pom(deps: list[tuple[str, str, str | None]], with_ns: bool = True) -> str:
    """Build a minimal pom.xml with given <dependency> rows.
    Each tuple is (groupId, artifactId, version). None version → omit.
    Note: <?xml?> MUST be at column 0 — no leading whitespace anywhere."""
    ns = ' xmlns="http://maven.apache.org/POM/4.0.0"' if with_ns else ""
    dep_xml = []
    for g, a, v in deps:
        ver_line = f"      <version>{v}</version>\n" if v is not None else ""
        dep_xml.append(
            f"    <dependency>\n"
            f"      <groupId>{g}</groupId>\n"
            f"      <artifactId>{a}</artifactId>\n"
            f"{ver_line}"
            f"    </dependency>"
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<project{ns}>\n'
        '  <modelVersion>4.0.0</modelVersion>\n'
        '  <groupId>example.test</groupId>\n'
        '  <artifactId>root</artifactId>\n'
        '  <version>1.0.0</version>\n'
        '  <dependencies>\n'
        + ("\n".join(dep_xml) + "\n" if dep_xml else "")
        + '  </dependencies>\n'
        '</project>\n'
    )


def _make_repo(tmp_path: Path, jars: list[tuple[str, str, str]]) -> Path:
    """Create a maven local repo skeleton with the given jars present."""
    repo = tmp_path / "m2_repo"
    for g, a, v in jars:
        d = repo / g.replace(".", "/") / a / v
        d.mkdir(parents=True)
        (d / f"{a}-{v}.jar").write_bytes(b"fake jar")
    return repo


# ── basic detection ──────────────────────────────────────────────────


def test_no_pom_returns_empty(tmp_path: Path) -> None:
    report = analyze_missing_snapshots(tmp_path, maven_local_repo=tmp_path / "m2")
    assert report.poms_scanned == 0
    assert report.missing == []
    assert not report.has_missing


def test_detects_missing_snapshot(tmp_path: Path) -> None:
    """The headline case: pom declares SNAPSHOT dep, maven repo lacks it."""
    pom = tmp_path / "pom.xml"
    pom.write_text(_pom([("com.paraview.aam", "tap-client", "1.0.0-SNAPSHOT")]))
    repo = _make_repo(tmp_path, jars=[])   # empty repo

    report = analyze_missing_snapshots(tmp_path, maven_local_repo=repo)

    assert report.poms_scanned == 1
    assert len(report.missing) == 1
    assert report.has_missing
    m = report.missing[0]
    assert m.group_id == "com.paraview.aam"
    assert m.artifact_id == "tap-client"
    assert m.version == "1.0.0-SNAPSHOT"
    assert m.coordinate == "com.paraview.aam:tap-client:1.0.0-SNAPSHOT"
    assert m.consuming_module == Path("pom.xml")


def test_skips_non_snapshot_versions(tmp_path: Path) -> None:
    """Released versions never trigger missing-SNAPSHOT warnings — even
    if absent from the repo (Maven Central will fetch them)."""
    pom = tmp_path / "pom.xml"
    pom.write_text(_pom([
        ("com.example", "released-lib", "2.5.0"),
        ("org.springframework", "spring-core", "6.1.0"),
    ]))
    repo = _make_repo(tmp_path, jars=[])

    report = analyze_missing_snapshots(tmp_path, maven_local_repo=repo)
    assert report.missing == []


def test_present_snapshot_not_flagged(tmp_path: Path) -> None:
    """When the SNAPSHOT IS in the local repo (because a prior scan
    built it), we don't flag it."""
    pom = tmp_path / "pom.xml"
    pom.write_text(_pom([("com.paraview.aam", "internal-lib", "1.0.0-SNAPSHOT")]))
    repo = _make_repo(tmp_path, jars=[
        ("com.paraview.aam", "internal-lib", "1.0.0-SNAPSHOT"),
    ])

    report = analyze_missing_snapshots(tmp_path, maven_local_repo=repo)
    assert report.missing == []


def test_mixed_present_and_missing(tmp_path: Path) -> None:
    """Realistic scenario: some deps in cache, others not."""
    pom = tmp_path / "pom.xml"
    pom.write_text(_pom([
        ("com.paraview.aam", "common-auth", "1.0.0-SNAPSHOT"),    # present
        ("com.paraview.aam", "tap-client",  "1.0.0-SNAPSHOT"),    # missing
        ("com.paraview.aam", "common-i18n", "1.0.0-SNAPSHOT"),    # present
    ]))
    repo = _make_repo(tmp_path, jars=[
        ("com.paraview.aam", "common-auth", "1.0.0-SNAPSHOT"),
        ("com.paraview.aam", "common-i18n", "1.0.0-SNAPSHOT"),
    ])

    report = analyze_missing_snapshots(tmp_path, maven_local_repo=repo)
    assert len(report.missing) == 1
    assert report.missing[0].artifact_id == "tap-client"


# ── multi-module ─────────────────────────────────────────────────────


def test_walks_subdirs_records_consuming_module(tmp_path: Path) -> None:
    """Multi-module project: SNAPSHOT in one module's pom only."""
    (tmp_path / "moduleA").mkdir()
    (tmp_path / "moduleB").mkdir()

    (tmp_path / "pom.xml").write_text(_pom([]))   # parent — no deps
    (tmp_path / "moduleA" / "pom.xml").write_text(
        _pom([("com.example", "lib-a", "1.0.0-SNAPSHOT")]),
    )
    (tmp_path / "moduleB" / "pom.xml").write_text(
        _pom([("com.example", "lib-b", "2.0.0")]),     # released, not flagged
    )
    repo = _make_repo(tmp_path, jars=[])

    report = analyze_missing_snapshots(tmp_path, maven_local_repo=repo)
    assert report.poms_scanned == 3
    assert len(report.missing) == 1
    assert report.missing[0].consuming_module == Path("moduleA/pom.xml")


def test_skips_target_and_build_dirs(tmp_path: Path) -> None:
    """Don't accidentally pick up pom.xml shipped inside `target/`
    (e.g. an unpacked dependency)."""
    (tmp_path / "target").mkdir()
    (tmp_path / "build").mkdir()
    (tmp_path / "target" / "pom.xml").write_text(_pom([("foo", "bar", "1.0.0-SNAPSHOT")]))
    (tmp_path / "build" / "pom.xml").write_text(_pom([("foo", "baz", "1.0.0-SNAPSHOT")]))
    (tmp_path / "pom.xml").write_text(_pom([]))

    report = analyze_missing_snapshots(
        tmp_path, maven_local_repo=tmp_path / "m2_repo",
    )
    assert report.poms_scanned == 1   # only the root pom


# ── unresolvable versions ────────────────────────────────────────────


def test_skips_property_versions(tmp_path: Path) -> None:
    """${revision} / ${spring.version} — we don't expand properties in
    phase 1; these get counted under `skipped_unversioned`."""
    pom = tmp_path / "pom.xml"
    pom.write_text(_pom([
        ("com.example", "uses-property", "${revision}"),
    ]))
    repo = _make_repo(tmp_path, jars=[])

    report = analyze_missing_snapshots(tmp_path, maven_local_repo=repo)
    assert report.missing == []
    assert report.skipped_unversioned == 1


def test_skips_missing_version(tmp_path: Path) -> None:
    """Version omitted entirely (parent dependencyManagement covers
    it) — out of scope for phase 1."""
    pom = tmp_path / "pom.xml"
    pom.write_text(_pom([("com.example", "managed-by-parent", None)]))
    repo = _make_repo(tmp_path, jars=[])

    report = analyze_missing_snapshots(tmp_path, maven_local_repo=repo)
    assert report.missing == []
    assert report.skipped_unversioned == 1


# ── XML quirks ───────────────────────────────────────────────────────


def test_works_without_namespace(tmp_path: Path) -> None:
    """Some hand-written poms omit the M2 namespace — should still work."""
    pom = tmp_path / "pom.xml"
    pom.write_text(_pom(
        [("foo", "bar", "1.0.0-SNAPSHOT")], with_ns=False,
    ))
    repo = _make_repo(tmp_path, jars=[])

    report = analyze_missing_snapshots(tmp_path, maven_local_repo=repo)
    assert len(report.missing) == 1
    assert report.missing[0].artifact_id == "bar"


def test_malformed_pom_skipped(tmp_path: Path) -> None:
    """A broken pom.xml shouldn't crash the analyzer."""
    (tmp_path / "pom.xml").write_text("<not-valid-xml<<<")
    (tmp_path / "good.xml").write_text("ignored — different filename")

    report = analyze_missing_snapshots(tmp_path, maven_local_repo=tmp_path / "m2")
    # poms_scanned counts files that were attempted (broken parse → 0
    # deps yielded but file is in the iteration count)
    assert report.poms_scanned == 1
    assert report.missing == []


# ── default repo path resolution ─────────────────────────────────────


def test_defaults_to_user_m2_repo(tmp_path: Path, monkeypatch) -> None:
    """When maven_local_repo not passed, default to ~/.m2/repository."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))

    (tmp_path / "pom.xml").write_text(_pom([("g", "a", "1.0.0-SNAPSHOT")]))
    report = analyze_missing_snapshots(tmp_path)
    assert len(report.missing) == 1   # ~/.m2 doesn't exist → all missing


# ── logging integration ──────────────────────────────────────────────


def test_log_emits_warning_per_missing(caplog) -> None:
    """Each missing SNAPSHOT gets its own WARNING log line."""
    import logging
    report = DependencyReport(
        poms_scanned=5,
        missing=[
            MissingSnapshot("com.x", "lib1", "1.0.0-SNAPSHOT", Path("a/pom.xml")),
            MissingSnapshot("com.y", "lib2", "2.0.0-SNAPSHOT", Path("b/pom.xml")),
        ],
        skipped_unversioned=0,
    )
    with caplog.at_level(logging.INFO):
        log_dependency_report(report, "test-service")

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 2
    assert "com.x:lib1:1.0.0-SNAPSHOT" in warnings[0].message
    assert "com.y:lib2:2.0.0-SNAPSHOT" in warnings[1].message
    assert "a/pom.xml" in warnings[0].message


def test_log_no_warning_when_clean(caplog) -> None:
    import logging
    report = DependencyReport(poms_scanned=3, missing=[], skipped_unversioned=0)
    with caplog.at_level(logging.INFO):
        log_dependency_report(report, "test-service")

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert warnings == []
