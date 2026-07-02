"""Tests for KnowledgeDocDiscoverer (convention layer only).

The AI classifier (KB-5) and pipeline integration (KB-7) have their own
test modules.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from textwrap import dedent

import pytest

from app.services.knowledge.discovery import (
    MAX_DOC_BYTES,
    DiscoveryResult,
    KnowledgeDocDiscoverer,
)


def write(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(dedent(content).lstrip(), encoding="utf-8")
    return p


@pytest.fixture
def discoverer() -> KnowledgeDocDiscoverer:
    return KnowledgeDocDiscoverer()


def test_claude_md_at_root(
    discoverer: KnowledgeDocDiscoverer, tmp_path: Path
) -> None:
    write(tmp_path, "CLAUDE.md", "# tap\n\nsome business context")

    result = discoverer.discover(tmp_path)

    assert len(result.convention_docs) == 1
    doc = result.convention_docs[0]
    assert doc.doc_path == "CLAUDE.md"
    assert doc.source == "convention"
    assert doc.content.startswith("# tap")
    assert doc.content_hash == hashlib.sha256(doc.content.encode()).hexdigest()
    assert result.candidates == []


def test_docs_ai_directory_recursive(
    discoverer: KnowledgeDocDiscoverer, tmp_path: Path
) -> None:
    write(tmp_path, "docs/ai/security.md", "security notes")
    write(tmp_path, "docs/ai/domain/glossary.md", "tenant, PEP, …")
    write(tmp_path, "docs/ai/notes.md", "general notes")

    result = discoverer.discover(tmp_path)

    paths = sorted(d.doc_path for d in result.convention_docs)
    assert paths == ["docs/ai/domain/glossary.md", "docs/ai/notes.md", "docs/ai/security.md"]
    assert all(d.source == "convention" for d in result.convention_docs)


def test_claude_md_plus_docs_ai_both_captured(
    discoverer: KnowledgeDocDiscoverer, tmp_path: Path
) -> None:
    write(tmp_path, "CLAUDE.md", "main context")
    write(tmp_path, "docs/ai/extra.md", "extra context")

    result = discoverer.discover(tmp_path)
    paths = sorted(d.doc_path for d in result.convention_docs)
    assert paths == ["CLAUDE.md", "docs/ai/extra.md"]


def test_other_md_files_become_candidates(
    discoverer: KnowledgeDocDiscoverer, tmp_path: Path
) -> None:
    write(tmp_path, "CLAUDE.md", "main")
    write(tmp_path, "README.md", "this is README for humans")
    write(tmp_path, "CHANGELOG.md", "v1.0 ...")
    write(tmp_path, "docs/architecture.md", "free-floating arch doc")

    result = discoverer.discover(tmp_path)

    # CLAUDE.md taken by convention; the rest are candidates
    assert [d.doc_path for d in result.convention_docs] == ["CLAUDE.md"]
    cand_paths = sorted(c.doc_path for c in result.candidates)
    assert cand_paths == ["CHANGELOG.md", "README.md", "docs/architecture.md"]


def test_excluded_dirs_skipped(
    discoverer: KnowledgeDocDiscoverer, tmp_path: Path
) -> None:
    write(tmp_path, "CLAUDE.md", "main")
    write(tmp_path, "node_modules/some-pkg/README.md", "vendor")
    write(tmp_path, "target/site/report.md", "build output")
    write(tmp_path, ".git/something.md", "git stuff")

    result = discoverer.discover(tmp_path)
    assert [d.doc_path for d in result.convention_docs] == ["CLAUDE.md"]
    assert result.candidates == []


def test_path_in_repo_monorepo_layout(
    discoverer: KnowledgeDocDiscoverer, tmp_path: Path
) -> None:
    write(tmp_path, "services/tap/CLAUDE.md", "tap context")
    write(tmp_path, "services/authz/CLAUDE.md", "authz context")

    # When we discover only `tap`, we shouldn't see authz's doc
    result = discoverer.discover(tmp_path, path_in_repo="services/tap")

    assert [d.doc_path for d in result.convention_docs] == ["CLAUDE.md"]
    assert result.convention_docs[0].content.startswith("tap context")


def test_path_in_repo_with_leading_slash_normalized(
    discoverer: KnowledgeDocDiscoverer, tmp_path: Path
) -> None:
    write(tmp_path, "services/tap/CLAUDE.md", "ok")

    result = discoverer.discover(tmp_path, path_in_repo="/services/tap/")
    assert [d.doc_path for d in result.convention_docs] == ["CLAUDE.md"]


def test_path_in_repo_traversal_blocked(
    discoverer: KnowledgeDocDiscoverer, tmp_path: Path
) -> None:
    """A malicious manifest can't escape the code root."""
    write(tmp_path, "CLAUDE.md", "safe")

    # ../ relative to the code root falls back to code_root itself
    result = discoverer.discover(tmp_path, path_in_repo="../../../etc")
    assert [d.doc_path for d in result.convention_docs] == ["CLAUDE.md"]


def test_nonexistent_service_root_returns_empty(
    discoverer: KnowledgeDocDiscoverer, tmp_path: Path
) -> None:
    result = discoverer.discover(tmp_path, path_in_repo="services/missing")
    assert result.convention_docs == []
    assert result.candidates == []


def test_oversize_doc_skipped(
    discoverer: KnowledgeDocDiscoverer, tmp_path: Path
) -> None:
    # Create a file just over the limit
    big = "x" * (MAX_DOC_BYTES + 1)
    write(tmp_path, "CLAUDE.md", big)

    result = discoverer.discover(tmp_path)
    assert result.convention_docs == []
    assert "CLAUDE.md" in result.skipped_too_large


def test_content_hash_deterministic(
    discoverer: KnowledgeDocDiscoverer, tmp_path: Path
) -> None:
    write(tmp_path, "CLAUDE.md", "stable content")
    first = discoverer.discover(tmp_path).convention_docs[0]
    second = discoverer.discover(tmp_path).convention_docs[0]
    assert first.content_hash == second.content_hash


def test_empty_directory(
    discoverer: KnowledgeDocDiscoverer, tmp_path: Path
) -> None:
    result = discoverer.discover(tmp_path)
    assert result.convention_docs == []
    assert result.candidates == []


def test_md_inside_docs_ai_not_double_counted(
    discoverer: KnowledgeDocDiscoverer, tmp_path: Path
) -> None:
    """A file under docs/ai/ must appear as convention, not as candidate."""
    write(tmp_path, "docs/ai/known.md", "yes")

    result = discoverer.discover(tmp_path)
    assert len(result.convention_docs) == 1
    assert result.candidates == []
