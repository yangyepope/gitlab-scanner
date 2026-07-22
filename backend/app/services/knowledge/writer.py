"""DB writer for service_knowledge_docs — ADR-0011 G2.

`upsert_docs()` writes a batch of DiscoveredDoc rows for one (service, sha)
in a single transaction, idempotent across re-runs:

  - If the row already exists with the same content_hash AND a matching
    classifier_prompt_version → it's left alone (cache hit)
  - If content_hash differs (file edited) → update everything in place
  - If prompt_version differs (classifier prompt changed) → re-classify

Uses dialect-agnostic SELECT + INSERT/UPDATE so it runs the same on
SQLite (tests) and PostgreSQL (prod). Avoids ON CONFLICT DO UPDATE
because SQLite's support is too version-gated for our test matrix.
"""
from __future__ import annotations

import logging
from datetime import datetime

from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ServiceKnowledgeDocRow

from .discovery import DiscoveredDoc

logger = logging.getLogger(__name__)


async def upsert_docs(
    session: AsyncSession,
    *,
    service_name: str,
    sha: str,
    docs: list[DiscoveredDoc],
    project: str = "default",
) -> "UpsertReport":
    """Persist (or skip) a batch of discovered docs for one (service, sha).

    Returns a report with counts useful for log / metric emission.
    """
    inserted = updated = skipped = 0
    now = datetime.now()

    for doc in docs:
        stmt = select(ServiceKnowledgeDocRow).where(
            and_(
                ServiceKnowledgeDocRow.project == project,
                ServiceKnowledgeDocRow.service_name == service_name,
                ServiceKnowledgeDocRow.sha == sha,
                ServiceKnowledgeDocRow.doc_path == doc.doc_path,
            )
        )
        existing = (await session.scalars(stmt)).first()

        if existing is None:
            session.add(ServiceKnowledgeDocRow(
                service_name=service_name,
                project=project,
                sha=sha,
                doc_path=doc.doc_path,
                content=doc.content,
                content_hash=doc.content_hash,
                source=doc.source,
                classification=doc.classification,
                classification_reason=doc.classification_reason,
                classifier_prompt_version=doc.classifier_prompt_version,
                human_edited=False,
                created_at=now,
            ))
            inserted += 1
            continue

        # An operator edited this doc via the admin API — manual edit wins,
        # re-ingestion leaves content/classification untouched (FEAT-018).
        if existing.human_edited:
            skipped += 1
            continue

        if (
            existing.content_hash == doc.content_hash
            and existing.classifier_prompt_version == doc.classifier_prompt_version
            and existing.source == doc.source
            and existing.classification == doc.classification
        ):
            # Already exactly the same — leave it alone.
            skipped += 1
            continue

        # Content changed (or classifier prompt bumped). Update in place
        # but keep the original created_at as historical record.
        existing.content = doc.content
        existing.content_hash = doc.content_hash
        existing.source = doc.source
        existing.classification = doc.classification
        existing.classification_reason = doc.classification_reason
        existing.classifier_prompt_version = doc.classifier_prompt_version
        updated += 1

    await session.flush()

    return UpsertReport(
        service_name=service_name,
        sha=sha,
        inserted=inserted,
        updated=updated,
        skipped=skipped,
    )


class UpsertReport:
    """Outcome of a single batch write — useful for logs / metrics."""

    def __init__(
        self,
        *,
        service_name: str,
        sha: str,
        inserted: int,
        updated: int,
        skipped: int,
    ) -> None:
        self.service_name = service_name
        self.sha = sha
        self.inserted = inserted
        self.updated = updated
        self.skipped = skipped

    @property
    def total_seen(self) -> int:
        return self.inserted + self.updated + self.skipped

    def __repr__(self) -> str:
        return (
            f"UpsertReport(service={self.service_name!r}, sha={self.sha[:8]!r}, "
            f"inserted={self.inserted}, updated={self.updated}, "
            f"skipped={self.skipped})"
        )
