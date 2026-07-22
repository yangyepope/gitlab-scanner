"""AI post-process finding review — DISC-002.

Re-judges TOOL-engine SAST findings (Semgrep / SpotBugs / CodeQL) AFTER
they're persisted, using call-graph reachability + the adversarial
refutation prompt reused from `engines/ai/verifier.py`. Writes one
`layer="post_process"` verdict per finding.

Philosophy — 纯记录不阻断: we NEVER delete a finding. Effect is
confidence-tiered (DISC-002):

  - false_positive @ >= AUTOCLOSE_CONFIDENCE (default high)
        → status=closed, closed_reason="ai_false_positive"
  - false_positive @ lower confidence
        → stays open, verdict attached only (downweight signal)
  - true_positive
        → stays open

`closed_reason="ai_false_positive"` is deliberately DISTINCT from the
human `"fp"` reason: `knowledge/context.py` only feeds `closed_reason="fp"`
back into the next scan's HARD CONSTRAINTS, so AI auto-closes do NOT
create a self-reinforcing loop.

Failure isolation: any LLM error / unparseable output → NO verdict, the
finding is left untouched (`verify_finding` returns a result with
`raw=None`, which we skip). CancelledError propagates (supersession).
Bounded concurrency on both the reachability probes and the LLM calls.
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import settings
from app.db.models import FindingRow, ServiceInterfaceRow
from app.services.knowledge.context import build_ai_context

from ..engines._base import accumulate_usage
from ..engines.ai.client import AIClient, build_ai_client
from ..engines.ai.scope import (
    CallGraphProvider,
    ReachableMethod,
    StubCallGraphProvider,
    assemble_code_bundle,
)
from ..engines.ai.verifier import verify_finding
from .writer import add_verdict, close_finding

logger = logging.getLogger(__name__)

PROMPT_VERSION = "finding-review-v1"

_CONF_RANK = {"low": 0, "medium": 1, "high": 2}

# Lines of context to slice around a finding when it sits OUTSIDE any
# interface-reachable method (dead-code fallback — no method bundle to show).
_FALLBACK_CONTEXT_LINES = 40


@dataclass
class ReviewReport:
    """Aggregate outcome of one service's review pass (for logging)."""

    reviewed: int = 0
    true_positive: int = 0
    false_positive: int = 0
    closed: int = 0
    skipped_error: int = 0
    enabled: bool = True
    # LLM cost observability (FEAT-009) — token usage across all review calls.
    input_tokens: int | None = None
    output_tokens: int | None = None
    model: str | None = None


class FindingReviewer:
    """Post-process reviewer over tool-engine SAST findings.

    Constructor knobs (all default from settings; injectable for tests):
      - session_factory: async_sessionmaker for DB reads/writes
      - client:          AIClient for the refutation LLM call
      - call_graph:      provider for interface→reachable-method resolution
                         (share the scanner's instance so the graph built
                         during the AI scan is reused, not rebuilt)
      - engines:         which finding.engine values are in scope
      - concurrency / autoclose_confidence / max_chars
    """

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        client: AIClient | None = None,
        call_graph: CallGraphProvider | None = None,
        engines: set[str] | None = None,
        concurrency: int | None = None,
        autoclose_confidence: str | None = None,
        max_chars: int | None = None,
    ) -> None:
        self._sessions = session_factory
        self._client = client or build_ai_client(
            model=settings.AI_FINDING_REVIEW_MODEL
        )
        self._call_graph = call_graph or StubCallGraphProvider()
        self._engines = engines or {
            e.strip()
            for e in settings.AI_FINDING_REVIEW_ENGINES.split(",")
            if e.strip()
        }
        self._concurrency = int(
            concurrency or settings.AI_FINDING_REVIEW_CONCURRENCY
        )
        self._autoclose_conf = (
            autoclose_confidence or settings.AI_FINDING_REVIEW_AUTOCLOSE_CONFIDENCE
        ).lower()
        self._max_chars = int(max_chars or settings.AI_ENGINE_MAX_FILE_CHARS)
        self._model = settings.AI_FINDING_REVIEW_MODEL

    async def review(
        self,
        *,
        service_name: str,
        code_root: Path,
        review_override: bool | None = None,
        project: str = "default",
    ) -> ReviewReport:
        """Review this service's open tool-engine SAST findings.

        `review_override`: per-scan flag from ServiceChange. None → fall
        back to the global `AI_FINDING_REVIEW_ENABLED`. When disabled, this
        is a no-op (returns immediately). `project` scopes all queries.
        """
        enabled = (
            review_override
            if review_override is not None
            else settings.AI_FINDING_REVIEW_ENABLED
        )
        if not enabled:
            return ReviewReport(enabled=False)

        # Gather context + the findings to review in one read session.
        async with self._sessions() as session:
            service_context = await build_ai_context(
                session, service_name=service_name, sha=None, project=project,
            )
            interfaces = (await session.scalars(
                select(ServiceInterfaceRow)
                .where(
                    ServiceInterfaceRow.service_name == service_name,
                    ServiceInterfaceRow.project == project,
                )
                .order_by(ServiceInterfaceRow.id)
            )).all()
            findings = (await session.scalars(
                select(FindingRow).where(
                    FindingRow.service_name == service_name,
                    FindingRow.project == project,
                    FindingRow.status == "open",
                    FindingRow.engine.in_(self._engines),
                )
            )).all()

        if not findings:
            return ReviewReport()

        # Build the reachable-method index once (interface → methods), then
        # judge each finding concurrently. AsyncSession is not concurrency-
        # safe, so the slow LLM phase runs session-free; DB writes happen
        # sequentially afterwards.
        reach_index = await self._build_reachable_index(code_root, interfaces)

        sem = asyncio.Semaphore(self._concurrency)

        # Per-review LLM token accumulator (FEAT-009). Mutated from concurrent
        # judge tasks — safe under single-threaded asyncio.
        usage_acc = {"input": 0, "output": 0, "model": None}

        async def judge(f: FindingRow):
            async with sem:
                return f, await self._review_one(
                    f, code_root, reach_index, service_context, usage_acc,
                )

        judged = await asyncio.gather(*(judge(f) for f in findings))

        report = await self._persist(judged)
        report.input_tokens = usage_acc["input"] or None
        report.output_tokens = usage_acc["output"] or None
        report.model = usage_acc["model"]
        return report

    # ── internals ────────────────────────────────────────────────────

    async def _persist(self, judged) -> ReviewReport:
        report = ReviewReport()
        async with self._sessions() as session:
            for f, verdict in judged:
                report.reviewed += 1
                if verdict is None:
                    report.skipped_error += 1
                    # Don't leave a SILENT gap: an inconclusive review (LLM
                    # error / unparseable) writes a `needs_review` marker
                    # (is_current) instead of nothing. This makes it
                    # distinguishable from never-reviewed, keeps the finding
                    # OPEN (never auto-closed on a failed review), and — since
                    # the finding stays open — it is re-selected and RE-JUDGED
                    # on the next review pass (transient failures self-heal).
                    await add_verdict(
                        session,
                        finding_id=f.id,
                        verdict="needs_review",
                        confidence="low",
                        layer="post_process",
                        reasoning="review inconclusive (LLM error/unparseable); "
                                  "will retry on next scan",
                        model=self._model,
                        prompt_version=PROMPT_VERSION,
                    )
                    continue
                kind, confidence, reasoning = verdict
                await add_verdict(
                    session,
                    finding_id=f.id,
                    verdict=kind,          # type: ignore[arg-type]
                    confidence=confidence,  # type: ignore[arg-type]
                    layer="post_process",
                    reasoning=reasoning,
                    model=self._model,
                    prompt_version=PROMPT_VERSION,
                )
                if kind == "false_positive":
                    report.false_positive += 1
                    if _CONF_RANK.get(confidence, 0) >= _CONF_RANK.get(
                        self._autoclose_conf, 2
                    ):
                        await close_finding(
                            session,
                            finding_id=f.id,
                            reason="ai_false_positive",
                            by="ai_review",
                            note=reasoning,
                        )
                        report.closed += 1
                else:
                    report.true_positive += 1
            await session.commit()

        logger.info(
            "finding review done — reviewed=%d tp=%d fp=%d closed=%d skipped=%d",
            report.reviewed, report.true_positive, report.false_positive,
            report.closed, report.skipped_error,
        )
        return report

    async def _build_reachable_index(
        self, code_root: Path, interfaces: list[ServiceInterfaceRow]
    ) -> dict[str, list[ReachableMethod]]:
        """file_path → reachable methods, unioned across all interfaces."""
        sem = asyncio.Semaphore(self._concurrency)

        async def reach(iface: ServiceInterfaceRow) -> list[ReachableMethod]:
            async with sem:
                try:
                    return await self._call_graph.reachable_from(
                        code_root=code_root, interface=iface,
                    )
                except Exception:  # provider failure must not abort review
                    logger.exception(
                        "review: reachable_from failed for interface=%s", iface.id,
                    )
                    return []

        lists = await asyncio.gather(*(reach(i) for i in interfaces))
        index: dict[str, list[ReachableMethod]] = {}
        for methods in lists:
            for m in methods:
                index.setdefault(m.file_path, []).append(m)
        return index

    async def _review_one(
        self,
        f: FindingRow,
        code_root: Path,
        reach_index: dict[str, list[ReachableMethod]],
        service_context: str,
        usage_acc: dict | None = None,
    ) -> tuple[str, str, str] | None:
        """Judge one finding. Returns (verdict, confidence, reasoning) or
        None when the LLM failed / produced unparseable output (→ leave the
        finding untouched)."""
        code, reachable = self._build_code(f, code_root, reach_index)

        result = await verify_finding(
            self._client,
            engine=f.engine,
            rule_id=f.rule_id,
            severity=f.severity,
            file_path=f.file_path or "",
            line_number=f.line_number,
            cwe_id=f.cwe_id,
            message=f.message or "",
            code=code,
            service_context=self._context_with_hint(service_context, reachable),
        )
        if usage_acc is not None:
            accumulate_usage(
                usage_acc, result.input_tokens, result.output_tokens, result.model,
            )
        # verify_finding never raises (except CancelledError, which
        # propagates). On error/unparseable it returns raw=None → skip.
        if result.raw is None:
            return None
        verdict = "false_positive" if result.refuted else "true_positive"
        return verdict, result.confidence, result.reason

    def _build_code(
        self,
        f: FindingRow,
        code_root: Path,
        reach_index: dict[str, list[ReachableMethod]],
    ) -> tuple[str, bool]:
        """Assemble the code the reviewer sees + whether the finding sits in
        interface-reachable code.

        In-scope methods for the finding's file give handler→service context
        (the whole point — cross-layer mitigations live there). If the
        finding is OUTSIDE every reachable method (likely dead code), we fall
        back to a window around the finding line and flag it unreachable.
        """
        file_methods = reach_index.get(f.file_path or "", [])
        reachable = self._is_reachable(f, file_methods)

        if file_methods:
            bundle, _ = assemble_code_bundle(
                code_root, file_methods, max_chars=self._max_chars,
            )
            if bundle:
                return bundle, reachable
        return self._window(f, code_root), reachable

    @staticmethod
    def _is_reachable(f: FindingRow, file_methods: list[ReachableMethod]) -> bool:
        if f.line_number is None:
            return bool(file_methods)
        return any(
            m.start_line <= f.line_number <= m.end_line for m in file_methods
        )

    def _window(self, f: FindingRow, code_root: Path) -> str:
        if not f.file_path:
            return ""
        try:
            text = (code_root / f.file_path).read_text(
                encoding="utf-8", errors="replace",
            )
        except OSError:
            return ""
        lines = text.splitlines()
        line = f.line_number or 1
        lo = max(0, line - 1 - _FALLBACK_CONTEXT_LINES)
        hi = min(len(lines), line + _FALLBACK_CONTEXT_LINES)
        sliced = "\n".join(lines[lo:hi])
        header = f"// ── {f.file_path}:{lo + 1}-{hi} (around finding) ──\n"
        return header + sliced

    @staticmethod
    def _context_with_hint(service_context: str, reachable: bool) -> str:
        """Prepend a reachability note to the real business context so the
        refutation prompt's 'Reachability gone' rubric can act on it —
        WITHOUT discarding the P0/P2 + deployment context it also relies on."""
        base = service_context or "(no business context available)"
        if reachable:
            return base
        hint = (
            "REACHABILITY NOTE: this finding's location is NOT inside any "
            "interface-reachable method (call graph shows it is not invoked "
            "from a network-reachable handler — possibly dead code). Weigh "
            "this toward refutation unless the code is an entry point the "
            "graph missed.\n\n"
        )
        return hint + base
