"""End-to-end knowledge ingestion for one service at one SHA.

Orchestrates the three-stage pipeline that runs after source pull:

  1. KnowledgeDocDiscoverer  →  convention docs + ai-candidate md files
  2. classify_candidates     →  AI verdict on each candidate (ai_context kept)
  3. upsert_docs             →  persist to service_knowledge_docs

This is the unit the scan worker calls. It's intentionally thin — every
piece has its own unit tests; this module is wiring + reporting.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from .classifier import Classifier, CompositeClassifier, classify_candidates
from .discovery import (
    DiscoveredDoc,
    DiscoveryResult,
    KnowledgeDocDiscoverer,
)
from .writer import UpsertReport, upsert_docs

logger = logging.getLogger(__name__)


@dataclass
class IngestionReport:
    """Result of one ingestion run."""

    discovery: DiscoveryResult
    ai_context_docs: list[DiscoveredDoc]
    write: UpsertReport

    @property
    def convention_count(self) -> int:
        return len(self.discovery.convention_docs)

    @property
    def candidate_count(self) -> int:
        return len(self.discovery.candidates)

    @property
    def ai_context_count(self) -> int:
        return len(self.ai_context_docs)


class KnowledgeIngestor:
    """Discovers + classifies + persists business-context docs.

    Constructor takes the classifier so the production wiring uses
    `CompositeClassifier()` (rule prefilter → Claude) and tests inject a
    stub. The discoverer is also injectable for test parity.
    """

    def __init__(
        self,
        *,
        classifier: Classifier | None = None,
        discoverer: KnowledgeDocDiscoverer | None = None,
    ) -> None:
        self._classifier = classifier or CompositeClassifier()
        self._discoverer = discoverer or KnowledgeDocDiscoverer()

    async def ingest(
        self,
        session: AsyncSession,
        *,
        service_name: str,
        sha: str,
        code_root: Path,
        path_in_repo: str = ".",
        project: str = "default",
    ) -> IngestionReport:
        """Run the full pipeline for one (service, sha, code_root)."""
        discovery = self._discoverer.discover(code_root, path_in_repo)

        # Convention docs are always kept; candidates need AI classification.
        ai_detected = await classify_candidates(
            discovery.candidates, classifier=self._classifier
        )

        all_docs = discovery.convention_docs + ai_detected

        write_report = await upsert_docs(
            session,
            service_name=service_name,
            sha=sha,
            docs=all_docs,
            project=project,
        )

        logger.info(
            "knowledge ingest: service=%s sha=%s convention=%d "
            "candidates=%d ai_kept=%d "
            "inserted=%d updated=%d skipped=%d",
            service_name, sha[:8],
            len(discovery.convention_docs),
            len(discovery.candidates),
            len(ai_detected),
            write_report.inserted,
            write_report.updated,
            write_report.skipped,
        )

        if discovery.skipped_too_large:
            logger.warning(
                "knowledge ingest: service=%s skipped %d oversize doc(s): %s",
                service_name, len(discovery.skipped_too_large),
                discovery.skipped_too_large,
            )

        return IngestionReport(
            discovery=discovery,
            ai_context_docs=ai_detected,
            write=write_report,
        )
