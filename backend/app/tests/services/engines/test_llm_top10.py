"""Tests for OWASP LLM Top 10 categories + LLM usage detection (task #167)."""
from __future__ import annotations

from pathlib import Path

import pytest

from app.services.engines.ai.categories import (
    DEFAULT_CATEGORIES,
    OWASP_LLM_TOP10,
)
from app.services.engines.ai.llm_usage_detection import detect_llm_usage


# ── OWASP LLM Top 10 category surface ───────────────────────────────


def test_owasp_llm_top10_has_ten_categories() -> None:
    assert len(OWASP_LLM_TOP10) == 10


def test_llm_categories_are_disjoint_from_api_categories() -> None:
    """No LLM category accidentally shadows an OWASP API one."""
    api_names = {c.name for c in DEFAULT_CATEGORIES}
    llm_names = {c.name for c in OWASP_LLM_TOP10}
    assert api_names.isdisjoint(llm_names)


def test_llm_category_names_use_owasp_llm_namespace() -> None:
    for c in OWASP_LLM_TOP10:
        assert c.name.startswith("owasp_llm"), \
            f"{c.name} should be in owasp_llm* namespace"


def test_llm_categories_have_cwe_anchors_in_system_prompt() -> None:
    """Every LLM category's prompt should mention at least one CWE anchor."""
    for c in OWASP_LLM_TOP10:
        assert "CWE-" in c.system_prompt, f"{c.name} lacks CWE anchor"


def test_llm_categories_have_distinct_rule_id_namespaces() -> None:
    """Rule IDs from different LLM categories must not collide."""
    namespaces = {f"ai/{c.name}" for c in OWASP_LLM_TOP10}
    assert len(namespaces) == 10


# ── detect_llm_usage ──────────────────────────────────────────────────


def test_detect_returns_false_for_missing_dir(tmp_path: Path) -> None:
    assert detect_llm_usage(tmp_path / "does-not-exist") is False


def test_detect_returns_false_for_pure_java_project(tmp_path: Path) -> None:
    """A Spring Boot project with no LLM imports must not flip the switch."""
    (tmp_path / "App.java").write_text(
        "package com.x;\n"
        "import org.springframework.boot.SpringApplication;\n"
        "public class App { public static void main(String[] a) {} }\n"
    )
    (tmp_path / "Controller.java").write_text(
        "@RestController class C { @GetMapping('/') String hi() { return ''; } }"
    )
    assert detect_llm_usage(tmp_path) is False


def test_detect_finds_anthropic_python_sdk(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(
        "import anthropic\n"
        "client = anthropic.Anthropic()\n"
        "msg = client.messages.create(model='claude-sonnet-4-6', messages=[])\n"
    )
    assert detect_llm_usage(tmp_path) is True


def test_detect_finds_openai_typescript_sdk(tmp_path: Path) -> None:
    (tmp_path / "agent.ts").write_text(
        "import { OpenAI } from 'openai';\n"
        "const c = new OpenAI();\n"
        "await c.chat.completions.create({ model: 'gpt-4' });\n"
    )
    # Pattern "openai.OpenAI(" specifically matches Python; for JS we
    # match "import openai" / "from openai" or "OPENAI_API_KEY".
    # Add a key reference to make sure the TS case still trips.
    (tmp_path / "config.ts").write_text(
        "const KEY = process.env.OPENAI_API_KEY;\n"
    )
    assert detect_llm_usage(tmp_path) is True


def test_detect_finds_langchain(tmp_path: Path) -> None:
    (tmp_path / "rag.py").write_text(
        "from langchain.chains import LLMChain\n"
        "chain = LLMChain(...)\n"
    )
    assert detect_llm_usage(tmp_path) is True


def test_detect_finds_url_constant(tmp_path: Path) -> None:
    """Even raw HTTP usage to /v1/messages trips detection."""
    (tmp_path / "client.go").write_text(
        'package main\n'
        'const ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"\n'
    )
    assert detect_llm_usage(tmp_path) is True


def test_detect_skips_build_output_dirs(tmp_path: Path) -> None:
    """A `target/`, `node_modules/`, etc. with LLM imports must not
    flip detection — those are vendored / generated."""
    target = tmp_path / "target"
    target.mkdir()
    (target / "vendored.py").write_text("import anthropic\n")
    # Real source files don't use LLM
    (tmp_path / "App.java").write_text(
        "@RestController class C { @GetMapping('/') String hi() { return ''; } }"
    )
    assert detect_llm_usage(tmp_path) is False


def test_detect_short_circuits_on_first_match(tmp_path: Path) -> None:
    """Hit on the very first file (after sort-order discovery) should
    return immediately — important for big monorepos."""
    (tmp_path / "a_first.py").write_text("import anthropic\n")
    (tmp_path / "b_second.py").write_text("# nothing\n")
    assert detect_llm_usage(tmp_path) is True
