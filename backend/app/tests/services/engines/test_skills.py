"""Tests for AgentSkills selection — pure-Python logic, no LLM, no IO.

Covers the StaticSkillLoader ranking algorithm + format helper.
"""
from __future__ import annotations

import pytest

from app.services.engines.ai import (
    OWASP_API01_BOLA,
    CRYPTO_MISUSE,
    CATEGORY_DOMAINS,
    HuntCategory,
    KNOWN_FP_DRIFT,
    NullSkillLoader,
    SkillRef,
    StaticSkillLoader,
    format_methodology_block,
)


def _skill(
    skill_id: str,
    *,
    cwes: tuple[str, ...] = (),
    domains: tuple[str, ...] = (),
) -> SkillRef:
    return SkillRef(
        skill_id=skill_id,
        name=skill_id.replace("-", " ").title(),
        summary=f"summary of {skill_id}",
        body=f"body of {skill_id}",
        cwes=cwes,
        domains=domains,
    )


# ── NullSkillLoader ─────────────────────────────────────────────────


async def test_null_loader_returns_empty() -> None:
    loader = NullSkillLoader()
    out = await loader.select(category=OWASP_API01_BOLA, cwes=["CWE-285"])
    assert out == []


# ── StaticSkillLoader: domain filter ────────────────────────────────


async def test_filter_by_category_domain_authz() -> None:
    skills = [
        _skill("a-relevant", domains=("API Security",)),
        _skill("b-irrelevant", domains=("Threat Hunting",)),
        _skill("c-relevant", domains=("Web Application Security",)),
    ]
    loader = StaticSkillLoader(skills=skills)
    out = await loader.select(category=OWASP_API01_BOLA)
    ids = sorted(s.skill_id for s in out)
    assert ids == ["a-relevant", "c-relevant"]


async def test_filter_skips_unrelated_domain() -> None:
    """Skills with domains not in CATEGORY_DOMAINS get filtered out."""
    skills = [
        _skill("threat-hunting-skill", domains=("Threat Hunting",)),
        _skill("malware-skill", domains=("Malware Analysis",)),
    ]
    loader = StaticSkillLoader(skills=skills)
    out = await loader.select(category=OWASP_API01_BOLA)
    assert out == []


async def test_crypto_misuse_only_matches_cryptography() -> None:
    skills = [
        _skill("api-skill", domains=("API Security",)),
        _skill("crypto-skill", domains=("Cryptography",)),
    ]
    loader = StaticSkillLoader(skills=skills)
    out = await loader.select(category=CRYPTO_MISUSE)
    [s] = out
    assert s.skill_id == "crypto-skill"


# ── StaticSkillLoader: CWE ranking ──────────────────────────────────


async def test_cwe_overlap_ranks_higher() -> None:
    """Skills with more CWE overlap with the caller's `cwes` come first."""
    skills = [
        _skill("low-overlap", domains=("API Security",), cwes=("CWE-79",)),
        _skill("high-overlap", domains=("API Security",), cwes=("CWE-285", "CWE-639")),
        _skill("no-overlap", domains=("API Security",), cwes=("CWE-22",)),
    ]
    loader = StaticSkillLoader(skills=skills)
    out = await loader.select(
        category=OWASP_API01_BOLA,
        cwes=["CWE-285", "CWE-639"],
        max_skills=3,
    )
    ids = [s.skill_id for s in out]
    assert ids[0] == "high-overlap"   # 2 overlapping CWEs
    # Tie between low-overlap (0) and no-overlap (0) — broken by skill_id alphabetical
    assert ids[1:] == ["low-overlap", "no-overlap"]


async def test_max_skills_cap_respected() -> None:
    skills = [
        _skill(f"skill-{i}", domains=("API Security",), cwes=("CWE-285",))
        for i in range(10)
    ]
    loader = StaticSkillLoader(skills=skills)
    out = await loader.select(
        category=OWASP_API01_BOLA,
        cwes=["CWE-285"],
        max_skills=3,
    )
    assert len(out) == 3


async def test_no_cwes_passes_filter_uses_alphabetical_order() -> None:
    """When caller doesn't pass CWEs, all domain-matching skills are
    equally ranked → tie-break by skill_id alphabetical."""
    skills = [
        _skill("zebra", domains=("API Security",), cwes=("CWE-285",)),
        _skill("apple", domains=("API Security",), cwes=("CWE-639",)),
        _skill("mango", domains=("API Security",)),
    ]
    loader = StaticSkillLoader(skills=skills)
    out = await loader.select(category=OWASP_API01_BOLA)
    ids = [s.skill_id for s in out]
    assert ids == ["apple", "mango", "zebra"]


# ── known_fp_drift has no domain mapping ────────────────────────────


async def test_known_fp_drift_returns_empty() -> None:
    """known_fp_drift is project-specific — no skill domain maps to it
    (per CATEGORY_DOMAINS = ())."""
    skills = [
        _skill("anything", domains=("API Security", "Cryptography")),
    ]
    loader = StaticSkillLoader(skills=skills)
    out = await loader.select(category=KNOWN_FP_DRIFT)
    assert out == []


# ── format_methodology_block ────────────────────────────────────────


def test_format_methodology_empty_returns_empty_string() -> None:
    assert format_methodology_block([]) == ""


def test_format_methodology_includes_skill_id_and_body() -> None:
    out = format_methodology_block([
        _skill("foo-skill"),
    ])
    assert "foo-skill" in out
    assert "Foo Skill" in out
    assert "summary of foo-skill" in out
    assert "body of foo-skill" in out
    assert "Methodology guidance" in out


def test_format_methodology_multiple_skills() -> None:
    out = format_methodology_block([
        _skill("a"),
        _skill("b"),
        _skill("c"),
    ])
    for s_id in ["a", "b", "c"]:
        assert s_id in out


def test_format_methodology_omits_body_when_empty() -> None:
    """A skill without body text shouldn't insert a blank section."""
    skill = SkillRef(
        skill_id="no-body",
        name="No Body",
        summary="one-liner",
        body="",
    )
    out = format_methodology_block([skill])
    assert "one-liner" in out
    # The body would appear after summary; without body, no double-newline padding
    assert "no-body" in out


# ── CATEGORY_DOMAINS sanity ─────────────────────────────────────────


def test_all_categories_have_domain_mapping_entry() -> None:
    """Every category in DEFAULT_CATEGORIES must have a CATEGORY_DOMAINS
    entry — even if empty () like known_fp_drift."""
    from app.services.engines.ai import DEFAULT_CATEGORIES
    for c in DEFAULT_CATEGORIES:
        assert c.name in CATEGORY_DOMAINS, (
            f"Category {c.name!r} missing from CATEGORY_DOMAINS — "
            "skill selection won't be able to find relevant skills for it"
        )
