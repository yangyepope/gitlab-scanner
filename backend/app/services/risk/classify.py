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
from app.services.engines._base import accumulate_usage
from app.services.knowledge.context import build_ai_context
from app.services.risk.classifier import (
    CLASSIFY_VERSION,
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
    # LLM cost observability (FEAT-009) — token usage across classify calls.
    input_tokens: int | None = None
    output_tokens: int | None = None
    model: str | None = None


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
        project: str = "default",
    ) -> RiskReport:
        interfaces = list((await session.scalars(
            select(ServiceInterfaceRow)
            .where(
                ServiceInterfaceRow.service_name == service_name,
                ServiceInterfaceRow.project == project,
            )
            .order_by(ServiceInterfaceRow.id)
        )).all())
        report = RiskReport(total=len(interfaces))
        if not interfaces:
            return report

        done = await fetch_done_risk_classifications(
            session, service_name=service_name, sha=sha,
            prompt_version=CLASSIFY_VERSION,
        )
        # Skip already-done (resume) AND human-locked interfaces — an
        # operator-edited business profile must not be clobbered by the AI
        # classifier (FEAT-022, parity with knowledge-doc human_edited).
        todo = [
            i for i in interfaces
            if i.id not in done and not i.human_locked
        ]
        report.skipped_resume = len(interfaces) - len(todo)
        if not todo:
            return report

        # Build business context ONCE — same string for every interface
        # maximizes Claude prompt-cache hits.
        try:
            biz_ctx = await build_ai_context(
                session, service_name=service_name, sha=sha, project=project,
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
        usage_acc = {"input": 0, "output": 0, "model": None}
        tasks = [asyncio.create_task(classify_one(i)) for i in todo]
        for fut in asyncio.as_completed(tasks):
            iface, result = await fut
            await write_risk_classification(
                session, interface_id=iface.id, result=result,
            )
            await record_risk_classification_attempt(
                session, service_name=service_name, sha=sha,
                interface_id=iface.id, prompt_version=CLASSIFY_VERSION,
                outcome="failed" if result.failed else "completed",
                project=project,
            )
            accumulate_usage(
                usage_acc, result.input_tokens, result.output_tokens, result.model,
            )
            if result.failed:
                report.failed += 1
            else:
                report.classified += 1

        report.input_tokens = usage_acc["input"] or None
        report.output_tokens = usage_acc["output"] or None
        report.model = usage_acc["model"]
        return report


async def build_scope_safe(code_root, interface, *, provider, max_chars):
    """Thin wrapper around engines/ai/scope.build_scope so the import stays
    lazy (avoids pulling the AI engine package at module import)."""
    from app.services.engines.ai.scope import build_scope
    return await build_scope(
        code_root, interface, provider=provider, max_chars=max_chars,
    )
