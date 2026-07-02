"""Interface risk-classification orchestrator.

Mirrors `knowledge/ingestor.py:KnowledgeIngestor.ingest()`:
  1. load this service's interfaces from DB,
  2. filter out interfaces already classified (resume),
  3. build the service business context once (reused → prompt-cache hits),
  4. per interface: slice handler code via the AI engine's build_scope(),
     classify (prefilter → LLM), write the 4 columns + a resume row in the
     same transaction (per-interface checkpoint = crash-safe, no re-pay).

Runs as a scan phase between knowledge ingest and the scan engines, so the
engines + AI prompt can use risk_level. Soft-fail: a classification error
must never abort the scan.
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.db.models import ServiceInterfaceRow
from app.services.knowledge.context import build_ai_context
from app.services.risk.classifier import (
    PROMPT_VERSION,
    CompositeRiskClassifier,
    RiskClassifier,
)
from app.services.risk.inputs import InterfaceRiskInput
from app.services.risk.writer import write_risk_classification
from app.services.scan_resume import (
    fetch_done_risk_classifications,
    record_risk_classification_attempt,
)

logger = logging.getLogger(__name__)


@dataclass
class RiskReport:
    total: int = 0          # interfaces considered
    classified: int = 0     # newly classified this run
    skipped_resume: int = 0  # already done in a prior run
    failed: int = 0         # LLM/parse failures (still recorded + defaulted)


class InterfaceRiskClassifier:
    """Phase driver. Default-constructs a CompositeRiskClassifier and the
    AI engine's call-graph provider (whole-file scope by default)."""

    def __init__(
        self,
        *,
        classifier: RiskClassifier | None = None,
        provider=None,
        concurrency: int | None = None,
        max_code_chars: int | None = None,
    ) -> None:
        self._classifier = classifier or CompositeRiskClassifier()
        if provider is None:
            # Lazy import — same whole-file provider the AI engine falls
            # back to. Replaceable with CodeQL-backed provider later.
            from app.services.engines.ai.scope import StubCallGraphProvider
            provider = StubCallGraphProvider()
        self._provider = provider
        self._concurrency = concurrency or settings.RISK_CLASSIFIER_CONCURRENCY
        self._max_code_chars = max_code_chars or settings.RISK_CLASSIFIER_MAX_CODE_CHARS

    async def classify(
        self,
        session: AsyncSession,
        *,
        service_name: str,
        sha: str,
        code_root: Path,
    ) -> RiskReport:
        interfaces = list((await session.scalars(
            select(ServiceInterfaceRow)
            .where(ServiceInterfaceRow.service_name == service_name)
            .order_by(ServiceInterfaceRow.id)
        )).all())
        report = RiskReport(total=len(interfaces))
        if not interfaces:
            return report

        done = await fetch_done_risk_classifications(
            session, service_name=service_name, sha=sha,
            prompt_version=PROMPT_VERSION,
        )
        todo = [i for i in interfaces if i.id not in done]
        report.skipped_resume = len(interfaces) - len(todo)
        if not todo:
            return report

        # Build business context ONCE — same string for every interface
        # maximizes Claude prompt-cache hits.
        try:
            biz_ctx = await build_ai_context(
                session, service_name=service_name, sha=sha,
            )
        except Exception:
            logger.exception("risk: build_ai_context failed; using empty context")
            biz_ctx = ""
        biz_excerpt = biz_ctx[: self._max_code_chars]

        sem = asyncio.Semaphore(self._concurrency)

        async def classify_one(iface: ServiceInterfaceRow):
            async with sem:
                # Slice handler code (whole-file by default).
                try:
                    scope = await build_scope_safe(
                        code_root, iface, provider=self._provider,
                        max_chars=self._max_code_chars,
                    )
                    code_excerpt = scope.code_bundle if scope else ""
                except Exception:
                    logger.exception("risk: scope build failed for iface=%s", iface.id)
                    code_excerpt = ""
                ctx = InterfaceRiskInput(
                    interface_id=iface.id,
                    http_method=iface.http_method,
                    path=iface.path,
                    handler=iface.handler,
                    description=iface.description,
                    handler_code_excerpt=code_excerpt,
                    business_context_excerpt=biz_excerpt,
                )
                return iface, await self._classifier.classify(ctx)

        # Classify concurrently, but write results sequentially so the
        # session isn't touched from multiple tasks at once.
        tasks = [asyncio.create_task(classify_one(i)) for i in todo]
        for fut in asyncio.as_completed(tasks):
            iface, result = await fut
            await write_risk_classification(
                session, interface_id=iface.id, result=result,
            )
            await record_risk_classification_attempt(
                session, service_name=service_name, sha=sha,
                interface_id=iface.id, prompt_version=PROMPT_VERSION,
                outcome="failed" if result.failed else "completed",
            )
            if result.failed:
                report.failed += 1
            else:
                report.classified += 1

        return report


async def build_scope_safe(code_root, interface, *, provider, max_chars):
    """Thin wrapper around engines/ai/scope.build_scope so the import stays
    lazy (avoids pulling the AI engine package at module import)."""
    from app.services.engines.ai.scope import build_scope
    return await build_scope(
        code_root, interface, provider=provider, max_chars=max_chars,
    )
