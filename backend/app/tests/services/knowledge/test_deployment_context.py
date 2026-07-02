"""Tests for deployment_context.parse_deployment_context (task #176)."""
from __future__ import annotations

import pytest

from app.services.knowledge.deployment_context import (
    DeploymentContext,
    parse_and_merge,
    parse_deployment_context,
)


# ── Empty / degenerate input ───────────────────────────────────────────


def test_empty_doc_returns_empty_context() -> None:
    ctx = parse_deployment_context(doc_text="")
    assert ctx.is_empty()
    assert ctx.to_prompt_block() == ""


def test_doc_without_recognised_sections_returns_empty() -> None:
    ctx = parse_deployment_context(doc_text="# README\n\nsome generic content\n")
    assert ctx.is_empty()


def test_doc_with_only_one_unrelated_section_returns_empty() -> None:
    ctx = parse_deployment_context(doc_text=(
        "# Project\n\n## Installation\n\nrun `pip install`\n"
    ))
    assert ctx.is_empty()


# ── Section recognition (zh + en + numbered) ───────────────────────────


def test_chinese_section_headers_recognised() -> None:
    text = (
        "# Service Context\n\n"
        "## 1. 部署模型\n\n"
        "单管理员部署,无终端用户。\n\n"
        "## 2. 在范围内\n\n"
        "- 默认密钥未改\n"
        "- 注入类\n\n"
        "## 3. 不在范围\n\n"
        "- 跨用户 BOLA 不适用\n"
    )
    ctx = parse_deployment_context(doc_text=text)
    assert "单管理员" in ctx.deployment_model
    assert any("默认密钥" in s for s in ctx.in_scope)
    assert any("跨用户" in s for s in ctx.out_of_scope)


def test_english_section_headers_recognised() -> None:
    text = (
        "# Spec\n\n"
        "## Deployment Model\n\nSingle admin only.\n\n"
        "## In Scope\n\n- Auth bypass\n- Injection\n\n"
        "## Out of Scope\n\n- Multi-tenant BOLA\n"
    )
    ctx = parse_deployment_context(doc_text=text)
    assert "Single admin" in ctx.deployment_model
    assert "Auth bypass" in ctx.in_scope
    assert "Multi-tenant BOLA" in ctx.out_of_scope


def test_numbered_chinese_headers_with_decorative_markers() -> None:
    """SECURITY.md uses '## 2. **在范围内(请汇报)的安全问题**'."""
    text = (
        "## 2. **在范围内(请汇报)的安全问题**\n\n"
        "- finding A\n"
        "- finding B\n"
    )
    ctx = parse_deployment_context(doc_text=text)
    assert ctx.in_scope == ["finding A", "finding B"]


# ── Nested sub-sections ────────────────────────────────────────────────


def test_nested_subsections_included_in_parent_scope() -> None:
    """SECURITY.md style: `## 2.` parent + `### 2.1 / 2.2 ...` children
    with bullets in the children. All children's bullets should accrue
    to the parent's section_key."""
    text = (
        "## 2. 在范围内\n\n"
        "下面是详细方向:\n\n"
        "### 2.1 认证\n\n"
        "- inner-secret 默认\n"
        "- replay 防护\n\n"
        "### 2.2 注入\n\n"
        "- SQL\n"
        "- XXE\n\n"
        "## 3. 不在范围\n\n"
        "- 公网攻击\n"
    )
    ctx = parse_deployment_context(doc_text=text)
    in_scope_text = " | ".join(ctx.in_scope)
    assert "inner-secret 默认" in in_scope_text
    assert "SQL" in in_scope_text
    assert "XXE" in in_scope_text
    assert ctx.out_of_scope == ["公网攻击"]


# ── Deployment table ───────────────────────────────────────────────────


def test_deployment_table_extracted_as_model_summary() -> None:
    text = (
        "## 部署模型\n\n"
        "| 维度 | 实际情况 |\n"
        "|---|---|\n"
        "| 管理员数量 | 单一 admin |\n"
        "| 终端用户 | 无 |\n"
        "| 网络位置 | 内网部署 |\n"
    )
    ctx = parse_deployment_context(doc_text=text)
    assert "管理员数量: 单一 admin" in ctx.deployment_model
    assert "网络位置: 内网部署" in ctx.deployment_model


# ── Defaults extraction ────────────────────────────────────────────────


def test_inline_default_phrase_captured() -> None:
    text = (
        "## 在范围内\n\n"
        "- inner-secret 默认值为 `paraview`,任何外部调用方知道就能伪造\n"
    )
    ctx = parse_deployment_context(doc_text=text)
    assert "paraview" in ctx.known_defaults.values()


def test_unrelated_backtick_pairs_not_treated_as_defaults() -> None:
    """`common-auth` `AuthenticationHandlerInterceptor` is a Java class
    name, NOT an assignment — must not be captured."""
    text = (
        "## 部署模型\n\n"
        "认证机制: `common-auth` `AuthenticationHandlerInterceptor` — "
        "内部调用走 inner-secret 头\n"
    )
    ctx = parse_deployment_context(doc_text=text)
    # No spurious entry — would be wrong key→wrong value otherwise
    assert "common-auth" not in ctx.known_defaults
    assert "AuthenticationHandlerInterceptor" not in ctx.known_defaults.values()


def test_explicit_assignment_form_captured() -> None:
    text = (
        "## 默认值\n\n"
        "- `inner-secret` = `paraview`\n"
        "- `api-key`: `dev-12345`\n"
    )
    ctx = parse_deployment_context(doc_text=text)
    assert ctx.known_defaults["inner-secret"] == "paraview"
    assert ctx.known_defaults["api-key"] == "dev-12345"


# ── Prompt block rendering ─────────────────────────────────────────────


def test_prompt_block_starts_with_hard_constraints_header() -> None:
    text = (
        "## 部署模型\n\nSingle admin.\n\n"
        "## 在范围内\n\n- A\n"
    )
    ctx = parse_deployment_context(doc_text=text)
    block = ctx.to_prompt_block()
    assert block.startswith("# HARD CONSTRAINTS")
    assert "Single admin" in block
    assert "audit deeply" in block.lower()


def test_empty_ctx_renders_empty_block() -> None:
    assert DeploymentContext().to_prompt_block() == ""


# ── parse_and_merge ────────────────────────────────────────────────────


def test_merge_concatenates_lists_dedupes() -> None:
    doc1 = (
        "SECURITY.md",
        "## 在范围内\n\n- inj\n- auth bypass\n",
    )
    doc2 = (
        "docs/ai/threat-model.md",
        "## 在范围内\n\n- auth bypass\n- ssrf\n",
    )
    merged = parse_and_merge([doc1, doc2])
    assert merged.in_scope == ["inj", "auth bypass", "ssrf"]


def test_merge_uses_first_non_empty_scalar() -> None:
    doc1 = ("a.md", "## 部署模型\n\n第一份说的\n")
    doc2 = ("b.md", "## 部署模型\n\n第二份说的\n")
    merged = parse_and_merge([doc1, doc2])
    assert "第一份说的" in merged.deployment_model
    assert "第二份说的" not in merged.deployment_model


# ── Real fixture ───────────────────────────────────────────────────────


def test_real_security_md_yields_useful_context() -> None:
    """aam-parent SECURITY.md should yield non-trivial extraction."""
    from pathlib import Path
    p = Path("/home/dreamer/aigs-security/aam-parent/SECURITY.md")
    if not p.is_file():
        pytest.skip("SECURITY.md fixture not available in this checkout")
    text = p.read_text()
    ctx = parse_deployment_context(doc_text=text, source_path="SECURITY.md")
    assert not ctx.is_empty()
    assert "单一 admin" in ctx.deployment_model or "管理员" in ctx.deployment_model
    assert len(ctx.in_scope) >= 5
    assert len(ctx.out_of_scope) >= 3
    assert any("paraview" in v for v in ctx.known_defaults.values())
