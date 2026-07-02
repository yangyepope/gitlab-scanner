"""Tests for rules registry — RuleSource adapters + RulesRegistry queries.

Uses small stub sources for isolated tests; one smoke test loads the
real data files (master_rules.json + ASVS).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.services.rules import (
    AsvsSource,
    CATEGORY_TO_QUERIES,
    MasterRulesSource,
    RuleRecord,
    RulesRegistry,
    build_default_registry,
)


# ── Stub source for isolated registry tests ────────────────────────


class _StubSource:
    def __init__(self, name: str, records: list[RuleRecord]) -> None:
        self.name = name
        self._records = records

    def iter_rules(self) -> list[RuleRecord]:
        return list(self._records)


def _rec(
    rule_id: str,
    *,
    source: str = "test",
    cwes: tuple[str, ...] = (),
    owasp_refs: tuple[str, ...] = (),
    asvs_refs: tuple[str, ...] = (),
    languages: tuple[str, ...] = (),
    description: str = "desc",
) -> RuleRecord:
    return RuleRecord(
        source=source,
        rule_id=rule_id,
        title=rule_id,
        description=description,
        cwes=cwes,
        owasp_refs=owasp_refs,
        asvs_refs=asvs_refs,
        languages=languages,
    )


# ── RulesRegistry — pure logic ──────────────────────────────────────


def test_empty_registry_returns_empty() -> None:
    r = RulesRegistry()
    assert r.all_rules() == []
    assert r.find_by_cwe("CWE-89") == []
    assert r.find_by_owasp("A03:2021") == []
    assert r.find_by_asvs("v5.0.0-8.1.1") == []


def test_register_and_indexes_built() -> None:
    r = RulesRegistry()
    src = _StubSource("test", [
        _rec("R1", cwes=("CWE-89",), owasp_refs=("A03:2021",), languages=("java",)),
        _rec("R2", cwes=("CWE-79",), owasp_refs=("A03:2021",), languages=("python",)),
    ])
    r.register(src)
    assert r.find_by_cwe("CWE-89") == [src.iter_rules()[0]]
    assert len(r.find_by_owasp("A03:2021")) == 2
    assert len(r.find_by_language("java")) == 1
    assert len(r.find_by_source("test")) == 2


def test_unregister_invalidates() -> None:
    r = RulesRegistry()
    src = _StubSource("a", [_rec("R1", cwes=("CWE-89",))])
    r.register(src)
    assert r.find_by_cwe("CWE-89")
    r.unregister("a")
    assert r.find_by_cwe("CWE-89") == []


def test_overwrite_warns(caplog: pytest.LogCaptureFixture) -> None:
    r = RulesRegistry()
    r.register(_StubSource("a", [_rec("R1")]))
    with caplog.at_level("WARNING"):
        r.register(_StubSource("a", [_rec("R2")]))
    assert any("overwriting" in rec.message for rec in caplog.records)


def test_multiple_sources_merge() -> None:
    r = RulesRegistry()
    r.register(_StubSource("a", [_rec("R1", source="a", cwes=("CWE-89",))]))
    r.register(_StubSource("b", [_rec("R2", source="b", cwes=("CWE-89",))]))
    rules = r.find_by_cwe("CWE-89")
    assert len(rules) == 2
    sources = sorted(rules, key=lambda x: x.source)
    assert [s.source for s in sources] == ["a", "b"]


def test_asvs_chapter_prefix_lookup() -> None:
    """find_by_asvs('V8') returns all chapter-8 rules even though they
    all have specific refs like v5.0.0-8.1.1 / v5.0.0-8.2.3."""
    r = RulesRegistry()
    r.register(_StubSource("asvs", [
        _rec("v5.0.0-8.1.1", asvs_refs=("v5.0.0-8.1.1",)),
        _rec("v5.0.0-8.2.3", asvs_refs=("v5.0.0-8.2.3",)),
        _rec("v5.0.0-6.1.1", asvs_refs=("v5.0.0-6.1.1",)),  # chapter 6
    ]))
    chapter8 = r.find_by_asvs("V8")
    refs = sorted(r.rule_id for r in chapter8)
    assert refs == ["v5.0.0-8.1.1", "v5.0.0-8.2.3"]


def test_asvs_exact_ref_still_works() -> None:
    r = RulesRegistry()
    r.register(_StubSource("asvs", [
        _rec("v5.0.0-8.1.1", asvs_refs=("v5.0.0-8.1.1",)),
    ]))
    exact = r.find_by_asvs("v5.0.0-8.1.1")
    assert len(exact) == 1


# ── find_relevant_to_category ──────────────────────────────────────


def test_find_relevant_to_category_owasp_api01() -> None:
    r = RulesRegistry()
    r.register(_StubSource("master", [
        _rec("R1", source="master", owasp_refs=("API01:2023",), cwes=("CWE-639",)),
        _rec("R2", source="master", owasp_refs=("API03:2023",)),  # different
    ]))
    r.register(_StubSource("asvs", [
        _rec("v5.0.0-8.1.1", source="asvs", asvs_refs=("v5.0.0-8.1.1",)),
    ]))

    found = r.find_relevant_to_category("owasp_api01_bola")
    # Should pull: R1 (OWASP API01 match), v5.0.0-8.1.1 (ASVS V8 = authorization)
    # R2 must not be in there
    ids = sorted(rec.rule_id for rec in found)
    assert "R1" in ids
    assert "v5.0.0-8.1.1" in ids
    assert "R2" not in ids


def test_find_relevant_to_category_dedup_across_sources() -> None:
    """Same rule found via OWASP query AND CWE query must appear once."""
    r = RulesRegistry()
    r.register(_StubSource("master", [
        _rec("R1", source="master", owasp_refs=("API01:2023",), cwes=("CWE-639",)),
    ]))
    found = r.find_relevant_to_category("owasp_api01_bola")
    assert len(found) == 1


def test_find_relevant_to_category_unknown_category_empty() -> None:
    r = RulesRegistry()
    r.register(_StubSource("a", [_rec("R1", cwes=("CWE-89",))]))
    assert r.find_relevant_to_category("not_a_category") == []


def test_find_relevant_to_category_language_filter() -> None:
    """Rules with languages=() are language-agnostic, always included.
    Rules with specific languages are filtered out if `language` doesn't match."""
    r = RulesRegistry()
    r.register(_StubSource("master", [
        _rec("R-java", source="master", owasp_refs=("API01:2023",), languages=("java",)),
        _rec("R-python", source="master", owasp_refs=("API01:2023",), languages=("python",)),
        _rec("R-any", source="master", owasp_refs=("API01:2023",), languages=()),
    ]))
    java_rules = r.find_relevant_to_category("owasp_api01_bola", language="java")
    ids = sorted(rec.rule_id for rec in java_rules)
    assert ids == ["R-any", "R-java"]   # python excluded


def test_find_relevant_max_rules_cap() -> None:
    r = RulesRegistry()
    r.register(_StubSource("master", [
        _rec(f"R{i}", source="master", owasp_refs=("API01:2023",))
        for i in range(50)
    ]))
    found = r.find_relevant_to_category("owasp_api01_bola", max_rules=10)
    assert len(found) == 10


def test_category_to_queries_covers_all_default_categories() -> None:
    """Every HuntCategory in DEFAULT_CATEGORIES must have a queries entry."""
    from app.services.engines.ai import DEFAULT_CATEGORIES
    for c in DEFAULT_CATEGORIES:
        assert c.name in CATEGORY_TO_QUERIES, (
            f"Category {c.name!r} missing from CATEGORY_TO_QUERIES"
        )


# ── MasterRulesSource — load the real file ─────────────────────────


def test_master_rules_source_loads_real_file() -> None:
    """Smoke: master_rules.json should load. Sanity-check the counts."""
    src = MasterRulesSource()
    rules = src.iter_rules()
    # Per project README, expect ~2,038 rules. Allow some drift but be loud
    # if it ever drops below ~1500 (would indicate parse breakage).
    assert len(rules) > 1500, f"only loaded {len(rules)} rules — parser broken?"
    # Sample structure
    sample = rules[0]
    assert sample.source == "master_rules"
    assert sample.rule_id.startswith("RULE-")


def test_master_rules_source_handles_missing_file(tmp_path: Path) -> None:
    src = MasterRulesSource(path=tmp_path / "nope.json")
    assert src.iter_rules() == []


def test_master_rules_normalizes_owasp_field(tmp_path: Path) -> None:
    """Verify 'A03' string gets normalized to 'A03:2021'."""
    fake = tmp_path / "fake.json"
    fake.write_text(json.dumps({
        "rules": [{
            "id": "RULE-1", "name": "test", "primary_cwe": "CWE-89",
            "owasp_top10_2021": "A03", "primary_language": "java",
            "descriptions": [{"tool": "Semgrep", "text": "SQL"}],
        }],
    }))
    src = MasterRulesSource(path=fake)
    [rule] = src.iter_rules()
    assert rule.owasp_refs == ("A03:2021",)


def test_master_rules_filters_none_cwe(tmp_path: Path) -> None:
    """primary_cwe='(none)' should be dropped."""
    fake = tmp_path / "fake.json"
    fake.write_text(json.dumps({
        "rules": [{
            "id": "RULE-1", "name": "test",
            "primary_cwe": "(none)", "all_cwes": ["(none)", "CWE-89"],
            "descriptions": [{"tool": "Semgrep", "text": "x"}],
        }],
    }))
    src = MasterRulesSource(path=fake)
    [rule] = src.iter_rules()
    assert rule.cwes == ("CWE-89",)


# ── AsvsSource — load the real file ────────────────────────────────


def test_asvs_source_loads_real_file() -> None:
    """Smoke: ASVS v5.0.0 should have 345 requirements per README."""
    src = AsvsSource()
    rules = src.iter_rules()
    # README claims 345; allow some drift
    assert 300 <= len(rules) <= 400, (
        f"loaded {len(rules)} ASVS requirements — expected ~345"
    )
    sample = rules[0]
    assert sample.source == "asvs"
    assert sample.rule_id.startswith("v5.0.0-")
    assert sample.license == "CC BY-SA 4.0"
    assert sample.level in ("L1", "L2", "L3")


def test_asvs_source_enriches_with_chapter_md() -> None:
    """Chapter markdown files contribute SEC-V style id, formatted intent,
    and human category label per the project's curated ASVS chapter docs.
    Verify the enrichment lands on every requirement."""
    src = AsvsSource()
    rules = src.iter_rules()
    # Every rule should have the [ASVS <ref>] prefix from MD `intent` field
    prefixed = [r for r in rules if r.description.startswith("[ASVS")]
    assert len(prefixed) == len(rules), (
        f"only {len(prefixed)}/{len(rules)} rules got chapter MD enrichment"
    )
    # Every rule should have a sec_id
    with_sec_id = [r for r in rules if r.extra.get("sec_id")]
    assert len(with_sec_id) == len(rules)
    # Spot-check format: SEC-V<chapter>-<chapter>-<section>-<req>
    sample = rules[0]
    assert sample.extra["sec_id"].startswith("SEC-V")
    assert sample.extra["category_label"]
    assert sample.extra["source_md_file"].endswith(".md")


def test_asvs_source_falls_back_to_json_when_chapter_md_missing(
    tmp_path: Path,
) -> None:
    """When chapters_dir doesn't exist, JSON description is used as-is."""
    # Build a tiny JSON file
    fake_json = tmp_path / "asvs.json"
    fake_json.write_text(json.dumps({
        "version": "5.0.0",
        "license": "CC BY-SA 4.0",
        "chapters": [{
            "number": 8, "title": "Authorization",
            "sections": [{
                "number": 1, "title": "Doc",
                "requirements": [{
                    "ref": "v5.0.0-8.1.1",
                    "description": "Verify authorization documentation exists.",
                    "level_name": "L1",
                }],
            }],
        }],
    }))
    src = AsvsSource(path=fake_json, chapters_dir=tmp_path / "nonexistent")
    [rule] = src.iter_rules()
    # No MD enrichment — description is raw JSON value, no [ASVS] prefix
    assert not rule.description.startswith("[ASVS")
    assert rule.description == "Verify authorization documentation exists."
    assert rule.extra["sec_id"] == ""


def test_asvs_source_handles_missing_file(tmp_path: Path) -> None:
    src = AsvsSource(path=tmp_path / "nope.json")
    assert src.iter_rules() == []


def test_asvs_chapter_v8_via_default_registry() -> None:
    """End-to-end: default registry can find ASVS V8 (Authorization)
    requirements by category-relevant lookup for owasp_api01_bola."""
    r = build_default_registry()
    relevant = r.find_relevant_to_category(
        "owasp_api01_bola", max_rules=50,
    )
    # Should include both Semgrep/CodeQL rules (CWE-639) AND ASVS V8.x.x refs
    sources = {rec.source for rec in relevant}
    assert "master_rules" in sources or "asvs" in sources
    # If ASVS loaded, V8 refs should be in there
    asvs_refs = [r.rule_id for r in relevant if r.source == "asvs"]
    if asvs_refs:
        assert all(ref.startswith("v5.0.0-8.") for ref in asvs_refs), (
            f"non-V8 ASVS refs leaked into owasp_api01_bola: {asvs_refs}"
        )
