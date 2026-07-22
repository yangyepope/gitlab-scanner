"""End-to-end tests for the knowledge ingestion pipeline.

Covers: discovery → classification → writer → context builder, exercised
against the in-memory SQLite test DB. Uses a stub classifier so no
network calls happen.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from textwrap import dedent

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import (
    Base,
    ServiceInterfaceRow,
    ServiceOutboundCallRow,
    make_sqlite_engine,
)
from app.services.knowledge import (
    PROMPT_VERSION,
    Category,
    ClassificationResult,
    ContextBudget,
    KnowledgeIngestor,
    MdCandidate,
    build_ai_context,
)


def write(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(dedent(content).lstrip(), encoding="utf-8")
    return p


@pytest_asyncio.fixture
async def session() -> AsyncSession:  # type: ignore[misc]
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as s:
        yield s
    await engine.dispose()


class StubClassifier:
    """Classifies based on file content keywords — deterministic, no AI."""

    def __init__(self, categorize_as: dict[str, Category] | None = None):
        self.categorize_as = categorize_as or {}

    async def classify(self, candidate: MdCandidate) -> ClassificationResult:
        category: Category = self.categorize_as.get(candidate.doc_path, "skip")
        return ClassificationResult(
            category=category,
            reason=f"stub mapped {candidate.doc_path} to {category}",
            prompt_version=PROMPT_VERSION,
        )


# ── ingestion end-to-end ─────────────────────────────────────────────


async def test_ingest_convention_docs_only(
    session: AsyncSession, tmp_path: Path
) -> None:
    write(tmp_path, "CLAUDE.md", "# tap\n\nrouting service")
    write(tmp_path, "docs/ai/security.md", "tenant isolation rules")

    ingestor = KnowledgeIngestor(classifier=StubClassifier())
    report = await ingestor.ingest(
        session,
        service_name="tap",
        sha="sha-1",
        code_root=tmp_path,
    )
    await session.commit()

    assert report.convention_count == 2
    assert report.candidate_count == 0
    assert report.ai_context_count == 0
    assert report.write.inserted == 2
    assert report.write.updated == 0
    assert report.write.skipped == 0


async def test_ingest_with_ai_fallback(
    session: AsyncSession, tmp_path: Path
) -> None:
    write(tmp_path, "CLAUDE.md", "main context")
    write(tmp_path, "docs/architecture.md", "free-floating biz doc")
    write(tmp_path, "CHANGELOG.md", "v1.0...")

    stub = StubClassifier(categorize_as={
        # CHANGELOG.md will be intercepted by RuleBasedPrefilter → skip
        # before reaching this stub — only architecture.md hits it.
        "docs/architecture.md": "ai_context",
    })
    ingestor = KnowledgeIngestor(
        classifier=_compose_with_prefilter(stub),
    )

    report = await ingestor.ingest(
        session, service_name="tap", sha="sha-1", code_root=tmp_path,
    )
    await session.commit()

    assert report.convention_count == 1            # CLAUDE.md
    assert report.candidate_count == 2             # architecture.md + CHANGELOG.md
    assert report.ai_context_count == 1            # architecture.md kept
    assert report.write.inserted == 2              # CLAUDE.md + architecture.md


async def test_reingest_same_content_skips_writes(
    session: AsyncSession, tmp_path: Path
) -> None:
    write(tmp_path, "CLAUDE.md", "stable")

    ingestor = KnowledgeIngestor(classifier=StubClassifier())

    first = await ingestor.ingest(
        session, service_name="tap", sha="sha-1", code_root=tmp_path
    )
    await session.commit()
    second = await ingestor.ingest(
        session, service_name="tap", sha="sha-1", code_root=tmp_path
    )
    await session.commit()

    assert first.write.inserted == 1
    assert second.write.inserted == 0
    assert second.write.updated == 0
    assert second.write.skipped == 1


async def test_reingest_changed_content_updates(
    session: AsyncSession, tmp_path: Path
) -> None:
    write(tmp_path, "CLAUDE.md", "v1")
    ingestor = KnowledgeIngestor(classifier=StubClassifier())
    await ingestor.ingest(
        session, service_name="tap", sha="sha-1", code_root=tmp_path
    )
    await session.commit()

    # Update file in place; reingest with SAME sha
    write(tmp_path, "CLAUDE.md", "v2 - improved")
    report = await ingestor.ingest(
        session, service_name="tap", sha="sha-1", code_root=tmp_path
    )
    await session.commit()

    assert report.write.updated == 1
    assert report.write.inserted == 0


async def test_different_sha_creates_independent_rows(
    session: AsyncSession, tmp_path: Path
) -> None:
    write(tmp_path, "CLAUDE.md", "same content")
    ingestor = KnowledgeIngestor(classifier=StubClassifier())

    await ingestor.ingest(
        session, service_name="tap", sha="sha-1", code_root=tmp_path
    )
    await session.commit()
    await ingestor.ingest(
        session, service_name="tap", sha="sha-2", code_root=tmp_path
    )
    await session.commit()

    # Each SHA gets its own row (ADR-0011 G1)
    from sqlalchemy import select
    from app.db import ServiceKnowledgeDocRow
    rows = (await session.scalars(
        select(ServiceKnowledgeDocRow).where(
            ServiceKnowledgeDocRow.service_name == "tap"
        )
    )).all()
    assert len(rows) == 2
    assert {r.sha for r in rows} == {"sha-1", "sha-2"}


async def test_user_doc_persisted_but_not_fed_to_ai(
    session: AsyncSession, tmp_path: Path
) -> None:
    """FEAT-018: a non-ai_context doc is stored (with its classification) for
    console visibility, but must NOT enter the AI scan context."""
    from sqlalchemy import select

    from app.db import ServiceKnowledgeDocRow

    write(tmp_path, "CLAUDE.md", "routing service")          # convention→ai_context
    write(tmp_path, "docs/notes.md", "UNIQUE_USER_DOC_MARKER")  # candidate→user_doc

    ingestor = KnowledgeIngestor(
        classifier=StubClassifier(categorize_as={"docs/notes.md": "user_doc"}),
    )
    await ingestor.ingest(
        session, service_name="tap", sha="sha-1", code_root=tmp_path
    )
    await session.commit()

    rows = {
        r.doc_path: r
        for r in (await session.scalars(select(ServiceKnowledgeDocRow))).all()
    }
    assert rows["CLAUDE.md"].classification == "ai_context"
    assert rows["docs/notes.md"].classification == "user_doc"

    ctx = await build_ai_context(session, service_name="tap", sha="sha-1")
    assert "routing service" in ctx                 # ai_context fed
    assert "UNIQUE_USER_DOC_MARKER" not in ctx       # user_doc NOT fed


async def test_human_edited_doc_survives_reingest(
    session: AsyncSession, tmp_path: Path
) -> None:
    """FEAT-018: a doc marked human_edited is never overwritten by a later
    re-ingestion, even when the repo file changed."""
    from sqlalchemy import select

    from app.db import ServiceKnowledgeDocRow

    write(tmp_path, "CLAUDE.md", "v1 content")
    ingestor = KnowledgeIngestor(classifier=StubClassifier())
    await ingestor.ingest(
        session, service_name="tap", sha="sha-1", code_root=tmp_path
    )
    await session.commit()

    # Operator edits via the console (human_edited + new content).
    row = (await session.scalars(select(ServiceKnowledgeDocRow))).one()
    row.human_edited = True
    row.content = "HUMAN EDITED"
    await session.commit()

    # Repo file changes; re-ingest the same sha.
    write(tmp_path, "CLAUDE.md", "v2 from repo")
    report = await ingestor.ingest(
        session, service_name="tap", sha="sha-1", code_root=tmp_path
    )
    await session.commit()

    assert report.write.updated == 0
    assert report.write.skipped == 1
    row = (await session.scalars(select(ServiceKnowledgeDocRow))).one()
    assert row.content == "HUMAN EDITED"


# ── build_ai_context ─────────────────────────────────────────────────


async def test_context_includes_docs(
    session: AsyncSession, tmp_path: Path
) -> None:
    write(tmp_path, "CLAUDE.md", "# tap\nrouting service")
    write(tmp_path, "docs/ai/data-model.md", "tenants table has dsn col")

    ingestor = KnowledgeIngestor(classifier=StubClassifier())
    await ingestor.ingest(
        session, service_name="tap", sha="sha-1", code_root=tmp_path
    )
    await session.commit()

    ctx = await build_ai_context(session, service_name="tap", sha="sha-1")

    assert "# Service Context: tap" in ctx
    assert "## Business Knowledge" in ctx
    assert "routing service" in ctx
    assert "tenants table has dsn col" in ctx
    assert "CLAUDE.md" in ctx
    assert "docs/ai/data-model.md" in ctx


async def test_context_with_no_docs_includes_friendly_marker(
    session: AsyncSession,
) -> None:
    ctx = await build_ai_context(session, service_name="ghost", sha="sha-x")
    assert "# Service Context: ghost" in ctx
    assert "No CLAUDE.md" in ctx


async def test_context_truncates_at_budget(
    session: AsyncSession, tmp_path: Path
) -> None:
    big = "huge doc " * 5000   # ~45 KB
    write(tmp_path, "CLAUDE.md", big)
    ingestor = KnowledgeIngestor(classifier=StubClassifier())
    await ingestor.ingest(
        session, service_name="tap", sha="sha-1", code_root=tmp_path
    )
    await session.commit()

    # Force a very small budget to trigger truncation
    ctx = await build_ai_context(
        session,
        service_name="tap",
        sha="sha-1",
        budget=ContextBudget(primary=500, related=500),
    )
    assert "_…[truncated:" in ctx
    assert len(ctx) < 5000   # well below the original 45K


async def test_context_includes_interfaces(
    session: AsyncSession, tmp_path: Path
) -> None:
    session.add(ServiceInterfaceRow(
        service_name="tap",
        http_method="GET",
        path="/tenant/list",
        handler="com.x.TenantController.list",
        business_summary="List all tenants",
        source="code",
        extracted_at=datetime.now(),
        source_sha="sha-1",
    ))
    await session.commit()

    ctx = await build_ai_context(session, service_name="tap", sha="sha-1")
    assert "## API Surface" in ctx
    assert "GET" in ctx
    assert "/tenant/list" in ctx
    assert "List all tenants" in ctx


async def test_context_renders_risk_tags(
    session: AsyncSession, tmp_path: Path
) -> None:
    """Once the risk phase populates risk_level/sensitivity/op_type, the AI
    context surfaces them as inline tags so the model prioritizes high-risk
    endpoints (B2)."""
    now = datetime.now()
    session.add_all([
        ServiceInterfaceRow(
            service_name="tap", http_method="POST", path="/pay/charge",
            handler="com.x.PayController.charge",
            risk_level="P0", sensitivity="financial", op_type="write",
            source="code", extracted_at=now, source_sha="sha-1",
        ),
        ServiceInterfaceRow(
            service_name="tap", http_method="GET", path="/health",
            handler="com.x.Health.check",
            risk_level="P2", sensitivity="internal", op_type="read",
            source="code", extracted_at=now, source_sha="sha-1",
        ),
    ])
    await session.commit()

    ctx = await build_ai_context(session, service_name="tap", sha="sha-1")
    assert "risk=P0" in ctx
    assert "sensitivity=financial" in ctx
    # P0 endpoint must be rendered before the P2 one (high-risk first).
    assert ctx.index("/pay/charge") < ctx.index("/health")


async def test_context_includes_outbound_calls(
    session: AsyncSession, tmp_path: Path
) -> None:
    session.add(ServiceOutboundCallRow(
        service_name="resource",
        target_host="tap",
        target_path="/tenant/enable/list",
        http_method="GET",
        caller_method="com.x.SyncJob.run",
        resolution="literal",
        confidence="high",
        extracted_at=datetime.now(),
    ))
    await session.commit()

    ctx = await build_ai_context(session, service_name="resource", sha="sha-1")
    assert "## Outbound Calls" in ctx
    assert "tap" in ctx
    assert "/tenant/enable/list" in ctx


async def test_context_with_related_services(
    session: AsyncSession, tmp_path: Path
) -> None:
    # Service A (primary) + Service B (related)
    write(tmp_path, "a/CLAUDE.md", "service A context")
    write(tmp_path, "b/CLAUDE.md", "service B context")

    ingestor = KnowledgeIngestor(classifier=StubClassifier())
    await ingestor.ingest(
        session, service_name="a", sha="sha-1",
        code_root=tmp_path, path_in_repo="a",
    )
    await ingestor.ingest(
        session, service_name="b", sha="sha-1",
        code_root=tmp_path, path_in_repo="b",
    )
    await session.commit()

    ctx = await build_ai_context(
        session, service_name="a", sha="sha-1",
        related_services=["b"],
    )
    assert "service A context" in ctx
    assert "# Related Service: b" in ctx
    assert "service B context" in ctx


# ── helpers ──────────────────────────────────────────────────────────


def _compose_with_prefilter(stub: StubClassifier):
    """Wrap a stub in the production CompositeClassifier so the rule-based
    prefilter (LICENSE/CHANGELOG → skip) still fires."""
    from app.services.knowledge.classifier import CompositeClassifier
    return CompositeClassifier(llm=stub)
