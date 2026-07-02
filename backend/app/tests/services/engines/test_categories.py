"""Tests for HuntCategory definitions — ADR-0015 §9 grounded set.

We don't test prompt content (that's editorial / model-dependent), but
we DO test structural invariants:
  - each prompt contains the required placeholders
  - DEFAULT_CATEGORIES has the right shape (12 entries; specific names)
  - rule_id naming convention matches the category name
  - prompt_version is set
"""
from __future__ import annotations

import pytest

from app.services.engines.ai import (
    CRYPTO_MISUSE,
    DEFAULT_CATEGORIES,
    HuntCategory,
    KNOWN_FP_DRIFT,
    OWASP_API01_BOLA,
    OWASP_API02_BROKEN_AUTHENTICATION,
    OWASP_API03_BOPLA,
    OWASP_API04_UNRESTRICTED_RESOURCE_CONSUMPTION,
    OWASP_API05_BFLA,
    OWASP_API06_SENSITIVE_BUSINESS_FLOWS,
    OWASP_API07_SSRF,
    OWASP_API08_SECURITY_MISCONFIGURATION,
    OWASP_API09_IMPROPER_INVENTORY,
    OWASP_API10_UNSAFE_CONSUMPTION,
)


ALL = list(DEFAULT_CATEGORIES)


# ── set shape ───────────────────────────────────────────────────────


def test_default_categories_has_twelve() -> None:
    """ADR-0015 §9: 10 OWASP API Top 10 + crypto_misuse + known_fp_drift."""
    assert len(DEFAULT_CATEGORIES) == 12


def test_default_categories_names() -> None:
    names = {c.name for c in DEFAULT_CATEGORIES}
    assert names == {
        "owasp_api01_bola",
        "owasp_api02_broken_authentication",
        "owasp_api03_bopla",
        "owasp_api04_unrestricted_resource_consumption",
        "owasp_api05_bfla",
        "owasp_api06_sensitive_business_flows",
        "owasp_api07_ssrf",
        "owasp_api08_security_misconfiguration",
        "owasp_api09_improper_inventory",
        "owasp_api10_unsafe_consumption_of_apis",
        "crypto_misuse",
        "known_fp_drift",
    }


def test_default_categories_listed_in_canonical_order() -> None:
    """OWASP API Top 10 first in numeric order; then crypto; then known_fp_drift."""
    names = [c.name for c in DEFAULT_CATEGORIES]
    assert names == [
        "owasp_api01_bola",
        "owasp_api02_broken_authentication",
        "owasp_api03_bopla",
        "owasp_api04_unrestricted_resource_consumption",
        "owasp_api05_bfla",
        "owasp_api06_sensitive_business_flows",
        "owasp_api07_ssrf",
        "owasp_api08_security_misconfiguration",
        "owasp_api09_improper_inventory",
        "owasp_api10_unsafe_consumption_of_apis",
        "crypto_misuse",
        "known_fp_drift",
    ]


# ── per-category structural invariants ─────────────────────────────


@pytest.mark.parametrize("category", ALL, ids=lambda c: c.name)
def test_category_is_hunt_category_instance(category) -> None:
    assert isinstance(category, HuntCategory)


@pytest.mark.parametrize("category", ALL, ids=lambda c: c.name)
def test_category_name_lowercase_snake_case(category: HuntCategory) -> None:
    assert category.name == category.name.lower()
    assert " " not in category.name


@pytest.mark.parametrize("category", ALL, ids=lambda c: c.name)
def test_category_prompt_version_set(category: HuntCategory) -> None:
    assert category.prompt_version
    assert category.prompt_version.startswith("v")


@pytest.mark.parametrize("category", ALL, ids=lambda c: c.name)
def test_user_template_has_required_placeholders(category: HuntCategory) -> None:
    """The user_prompt_template MUST take {service_context}, {file_path},
    {code}, and {rules_block} — that's the contract AIEngine fills."""
    template = category.user_prompt_template
    assert "{service_context}" in template
    assert "{file_path}" in template
    assert "{code}" in template
    assert "{rules_block}" in template


@pytest.mark.parametrize("category", ALL, ids=lambda c: c.name)
def test_user_template_renders_with_test_values(category: HuntCategory) -> None:
    """Template.format() must succeed with realistic inputs — guards
    against accidental literal {braces} that aren't placeholders."""
    rendered = category.user_prompt_template.format(
        service_context="(context)",
        file_path="X.java",
        code="class X {}",
        rules_block="(rules)",
    )
    assert "(context)" in rendered
    assert "X.java" in rendered
    assert "class X {}" in rendered
    assert "(rules)" in rendered


@pytest.mark.parametrize("category", ALL, ids=lambda c: c.name)
def test_system_prompt_mentions_rule_id_namespace(category: HuntCategory) -> None:
    """Prompts should tell the model to emit rule_ids under the
    `ai/<category-name>/...` namespace so downstream filtering works."""
    expected_prefix = f"ai/{category.name}/"
    assert expected_prefix in category.system_prompt, (
        f"Category {category.name!r} system prompt should mention "
        f"{expected_prefix!r} for rule_id namespacing"
    )


@pytest.mark.parametrize("category", ALL, ids=lambda c: c.name)
def test_system_prompt_specifies_json_only(category: HuntCategory) -> None:
    """All categories produce JSON; system prompt must enforce that."""
    sys = category.system_prompt.lower()
    assert "json" in sys


@pytest.mark.parametrize("category", ALL, ids=lambda c: c.name)
def test_system_prompt_explicit_about_dont_dupe_semgrep(
    category: HuntCategory,
) -> None:
    """Each AI category must explicitly tell the model NOT to duplicate
    Semgrep / CodeQL coverage. Without this guardrail, AI just becomes
    a slow expensive Semgrep.

    The shared `_system_prompt` builder always includes a Semgrep mention
    in the "DO NOT report" footer, so this test is also a guard against
    accidental footer changes.
    """
    assert "Semgrep" in category.system_prompt


@pytest.mark.parametrize("category", ALL, ids=lambda c: c.name)
def test_system_prompt_includes_cwe_anchors(category: HuntCategory) -> None:
    """Every grounded category must list its CWE anchors so the model
    knows which CWE-IDs to emit in findings."""
    assert "CWE-" in category.system_prompt


def test_categories_have_distinct_system_prompts() -> None:
    """No copy-paste between categories — each should be doing something
    different per ADR-0015 §9."""
    seen: set[str] = set()
    for c in ALL:
        # Use first 300 chars as a fingerprint (includes title + role intro)
        fingerprint = c.system_prompt[:300]
        assert fingerprint not in seen, f"Duplicate system prompt in {c.name}"
        seen.add(fingerprint)


def test_categories_have_distinct_names() -> None:
    names = [c.name for c in ALL]
    assert len(names) == len(set(names))


# ── OWASP API Top 10 coverage check ─────────────────────────────────


def test_owasp_api_top_10_all_present() -> None:
    """All 10 OWASP API Top 10 (2023) categories must be in the set."""
    owasp_categories = [
        OWASP_API01_BOLA,
        OWASP_API02_BROKEN_AUTHENTICATION,
        OWASP_API03_BOPLA,
        OWASP_API04_UNRESTRICTED_RESOURCE_CONSUMPTION,
        OWASP_API05_BFLA,
        OWASP_API06_SENSITIVE_BUSINESS_FLOWS,
        OWASP_API07_SSRF,
        OWASP_API08_SECURITY_MISCONFIGURATION,
        OWASP_API09_IMPROPER_INVENTORY,
        OWASP_API10_UNSAFE_CONSUMPTION,
    ]
    assert len(owasp_categories) == 10
    for c in owasp_categories:
        assert c in DEFAULT_CATEGORIES
        assert c.name.startswith("owasp_api")
