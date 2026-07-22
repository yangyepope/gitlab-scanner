"""AI scan engine — implements ADR-0015 §4 (AI as a per-interface scan engine).

Per ADR-0015:
  - Scope of one LLM call = one (interface, category) pair
  - Input = handler + reachable code (from CodeQL call graph in prod;
            stub provider in Phase 1) + master_rules.json CWE descriptions
            + CLAUDE.md + interface metadata
  - Output = findings, each carrying `interface_id` directly (no L2
             attribution needed downstream)

Failure modes (each maps to a `ScanResult.status`):
  - Context gather error (DB / disk) → "engine_error"
  - No interfaces in DB → "ok" with empty findings (graceful)
  - Per (interface, category) LLM call fails → that pair returns [];
    other pairs continue. Whole engine stays "ok".
"""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import settings
from app.db.models import FindingRow, ServiceInterfaceRow
from app.services.engines.semgrep import ScanResult
from app.services.engines._base import accumulate_usage
from app.services.findings import FindingInput, ScanVerdictInput
from app.services.knowledge import build_ai_context
from app.services.rules import (
    RulesRegistry,
    build_default_registry as build_default_rules_registry,
    format_rules_block,
)

from .categories import HuntCategory
from .client import AIClient, AnthropicAIClient, parse_json_response
from .cross_service import CrossServiceResolver, CrossServiceTarget
from .skills import NullSkillLoader, SkillLoader, format_methodology_block
from .scope import (
    CallGraphProvider,
    InterfaceScope,
    ReachableMethod,
    StubCallGraphProvider,
    assemble_code_bundle,
    build_scope,
)

logger = logging.getLogger(__name__)

ENGINE_NAME = "ai_agentskills"


@dataclass
class _InterfaceScanPlan:
    """One LLM call's worth of work: (interface scope × category)."""

    scope: InterfaceScope
    category: HuntCategory


class AIEngine:
    """Per-interface AI scan engine (ADR-0015 §4).

    Constructor takes:
      - `client`:           AIClient for LLM calls
      - `session_factory`:  for reading CLAUDE.md + interface inventory
      - `call_graph`:       Provider that returns reachable methods for each
                            interface. Phase 1 default = StubCallGraphProvider
                            (whole-handler-file); CodeQL provider replaces
                            this when available.
      - `categories`:       HuntCategory list; None (default) = load the
                            editable set from the DB each scan (FEAT-017),
                            falling back to code constants on an empty table
      - `concurrency`:      max parallel LLM calls
      - `max_scope_chars`:  per-scope token budget; over → truncate
    """

    def __init__(
        self,
        *,
        client: AIClient | None = None,
        session_factory: async_sessionmaker[AsyncSession],
        call_graph: CallGraphProvider | None = None,
        categories: list[HuntCategory] | None = None,
        concurrency: int | None = None,
        max_scope_chars: int | None = None,
        rules_registry: RulesRegistry | None = None,
        max_rules_per_category: int = 30,
        max_rules_block_chars: int = 8000,
        engine_name: str = ENGINE_NAME,
        cross_service: CrossServiceResolver | None = None,
        enable_cross_service: bool = True,
        skill_loader: "SkillLoader | None" = None,
        max_methodology_block_chars: int = 60_000,
        # LLM Top 10 categories added only when scan.py's
        # detect_llm_usage(code_root) returns True (task #167).
        extra_categories_if_llm: list[HuntCategory] | None = None,
    ) -> None:
        self._client = client or AnthropicAIClient()
        self._sessions = session_factory
        self._call_graph = call_graph or StubCallGraphProvider()
        # None = load the category set from the DB each scan (FEAT-017,
        # editable + hot-reload). An explicit list (tests / callers that
        # pin categories) bypasses the DB and is used verbatim.
        self._categories = categories
        self._extra_categories_if_llm = list(extra_categories_if_llm or [])
        # An explicit `concurrency=` (tests) wins over per-project resolution;
        # None → resolved per-project in scan() (FEAT-027), default from settings.
        self._concurrency_arg = concurrency
        self._concurrency = concurrency or settings.AI_ENGINE_CONCURRENCY
        self._max_scope_chars = (
            max_scope_chars if max_scope_chars is not None
            else settings.AI_ENGINE_MAX_FILE_CHARS
        )
        # Rules registry: AI consumes master_rules + ASVS + future sources
        # via this. `build_default_rules_registry()` registers all built-in
        # adapters; tests can pass an empty / stub registry.
        self._rules_registry = (
            rules_registry if rules_registry is not None
            else build_default_rules_registry()
        )
        self._max_rules_per_category = max_rules_per_category
        self._max_rules_block_chars = max_rules_block_chars
        # ADR-0015 §7: engine_name is the dedup_key axis between dual passes
        # ("ai_sonnet" / "ai_opus"). Different names → different rows.
        self._engine_name = engine_name
        # Public alias: RealScanner's engine loop, resume dedup, and per-engine
        # cost rows key off `getattr(engine, "engine_name", ...)`. Without a
        # public attribute both AI passes would collapse to the class name
        # "AIEngine" and collide (opus overwriting sonnet). Expose it so the
        # two passes stay distinct everywhere. (FEAT-009)
        self.engine_name = engine_name
        # Tech stack — set per-scan via scan(tech_stack=...) kwarg. Used
        # to substitute the __TECH_STACK__ token in category prompts so
        # the same 22 categories work for Java / Python / Go / etc.
        self._tech_stack: str | None = None
        self._project: str = "default"
        # Adversarial verification toggle (task #179). When True, each
        # AI finding gets a second-pass LLM that tries to refute it;
        # refuted findings are dropped.
        self._verify_enabled = settings.AI_ENGINE_VERIFY
        # Selective-verify severities (FEAT-023). Resolved per-project in scan()
        # (FEAT-027); this construction default covers the no-scan case.
        self._verify_severities = settings.AI_ENGINE_VERIFY_SEVERITIES
        # ADR-0015 §6: cross-service Feign join. When enabled, AI scope
        # for an interface extends to include the handler code of the
        # downstream interface it calls via Feign.
        self._enable_cross_service = enable_cross_service
        self._cross_service = (
            cross_service if cross_service is not None
            else CrossServiceResolver(session_factory)
        )
        # Cache rules_block per category — same set across all interfaces
        self._rules_block_cache: dict[str, str] = {}
        # Skill loader (task #162) — injects category-specific methodology
        # into the system prompt. Defaults to NullSkillLoader so AIEngine
        # remains functional without vendored skills.
        self._skill_loader = skill_loader or NullSkillLoader()
        self._max_methodology_chars = max_methodology_block_chars
        # Cache methodology per category — same skill set across all
        # interfaces in this category → identical system prompt prefix
        # → maximal Claude prompt-cache hit rate.
        self._methodology_cache: dict[str, str] = {}

    async def scan(
        self, code_root: Path, *, service_name: str, sha: str | None = None,
        tech_stack: str | None = None, run_id: int | None = None,
        project: str = "default",
    ) -> ScanResult:
        # Stash for _scan_one to substitute __TECH_STACK__ in prompts
        self._tech_stack = tech_stack
        # Multi-project scoping (FEAT-025) — stamped onto every FindingInput
        # so AI findings (persisted via the per-plan checkpoint) carry project.
        self._project = project

        # Per-project scan-config overrides (FEAT-027 / M3): verify toggle,
        # verify severities and concurrency resolve to this project's value if
        # it overrode them, else the global settings value. Read once per scan
        # (same single-scan-per-engine-instance assumption as self._project /
        # self._tech_stack above). An explicit construction-time concurrency=
        # (tests) still wins.
        from app.services.project_config_store import resolve_scan_config
        async with self._sessions() as session:
            eff = await resolve_scan_config(session, project)
        self._verify_enabled = eff["AI_ENGINE_VERIFY"]
        self._verify_severities = eff["AI_ENGINE_VERIFY_SEVERITIES"]
        self._concurrency = self._concurrency_arg or eff["AI_ENGINE_CONCURRENCY"]

        # Resolve the category set. When categories weren't pinned at
        # construction (production), load them from the DB each scan so
        # console edits (prompt/enable/add) apply on the next scan without a
        # restart (FEAT-017). Empty table → load_hunt_categories falls back
        # to the code constants, so behavior is unchanged until seeded.
        if self._categories is not None:
            base_categories = list(self._categories)
            llm_categories = list(self._extra_categories_if_llm)
        else:
            from .category_store import load_hunt_categories
            async with self._sessions() as session:
                base_categories, llm_categories = await load_hunt_categories(
                    session
                )

        if not base_categories:
            return ScanResult(status="ok", findings=[])

        # Detect LLM usage in the codebase and append LLM Top 10 audit
        # categories if matched. Done per-scan rather than at construction
        # because RealScanner builds engines once and reuses across many
        # services (task #167).
        active_categories = list(base_categories)
        if llm_categories:
            from .llm_usage_detection import detect_llm_usage
            if detect_llm_usage(code_root):
                active_categories.extend(llm_categories)
                logger.info(
                    "AIEngine[%s]: LLM usage detected — adding %d "
                    "LLM-specific categories (now %d total)",
                    self._engine_name,
                    len(llm_categories),
                    len(active_categories),
                )

        # Short-circuit when the LLM client isn't configured (e.g. no
        # ANTHROPIC_API_KEY). Without this, AIEngine would iterate
        # 100s of interfaces × 12 categories of plans and log a warning
        # per failed call — drowning the operator in noise. The actual
        # per-call check still exists at the bottom of the stack as a
        # last-resort guard.
        if not self._client.is_configured():
            logger.info(
                "AIEngine[%s]: LLM client not configured — engine skipped "
                "(set ANTHROPIC_API_KEY in .env to enable)",
                self._engine_name,
            )
            return ScanResult(
                status="skipped", findings=[],
                message=f"{self._engine_name}: LLM client not configured",
            )

        try:
            service_ctx, interfaces = await self._gather_context(service_name)
        except Exception as exc:
            logger.exception(
                "AIEngine: failed to gather context for service=%s",
                service_name,
            )
            return ScanResult(
                status="engine_error", findings=[],
                message=f"context gather failed: {exc}",
            )

        if not interfaces:
            logger.info(
                "AIEngine: no interfaces known for service=%s — nothing to scan",
                service_name,
            )
            return ScanResult(status="ok", findings=[])

        # Build scopes per interface (one call to provider per interface)
        scopes = await self._build_scopes(code_root, interfaces)
        if not scopes:
            logger.info(
                "AIEngine: scope assembly produced 0 scopes for service=%s",
                service_name,
            )
            return ScanResult(status="ok", findings=[])

        # Build plans: (interface scope × category) cartesian product
        plans = [
            _InterfaceScanPlan(scope=s, category=c)
            for s in scopes
            for c in active_categories
        ]
        total_plans = len(plans)

        # Resume: if a prior scan of (service, sha) attempted any plans
        # (regardless of completion), skip them. The `ai_plan_runs`
        # table records every plan attempt; resume just filters.
        skipped = 0
        if sha is not None:
            from app.services.scan_resume import (
                fetch_done_ai_plans,
                filter_plans,
            )
            async with self._sessions() as session:
                done_keys = await fetch_done_ai_plans(
                    session, service_name=service_name, sha=sha,
                    engine_name=self._engine_name,
                )
            if done_keys:
                plans, skipped = filter_plans(
                    plans, done_keys,
                    key_fn=lambda p: (
                        p.scope.interface_id, p.category.name,
                        p.category.prompt_version,
                    ),
                )
                logger.info(
                    "AIEngine[%s]: resume — %d/%d plans already done, "
                    "running remaining %d",
                    self._engine_name, skipped, total_plans, len(plans),
                )

        logger.info(
            "AIEngine: service=%s plans=%d (interfaces=%d × categories=%d, "
            "skipped_resume=%d)",
            service_name, len(plans), len(scopes), len(active_categories),
            skipped,
        )

        if not plans:
            # Everything already done — return empty list; the finding
            # rows from prior runs are still in DB.
            return ScanResult(status="ok", findings=[])

        # Concurrency cap to control LLM RPM / cost
        sem = asyncio.Semaphore(self._concurrency)

        # Per-plan checkpoint: each finished plan immediately persists its
        # findings + writes an ai_plan_runs row, IN THE SAME TRANSACTION.
        # That way an interrupted scan can resume by re-querying done plans
        # next time (task #174). When `sha` is None (legacy path / tests
        # without a SHA), checkpointing is skipped.
        from app.services.findings import (
            add_verdict,
            link_finding_to_interface,
            upsert_finding,
        )
        from app.services.scan_resume import record_ai_plan_attempt

        async def checkpoint_plan(
            plan: _InterfaceScanPlan,
            plan_findings: list[FindingInput],
            outcome: str,
        ) -> None:
            if sha is None:
                return
            try:
                async with self._sessions() as session:
                    for f in plan_findings:
                        # Atomic per-plan write (task #174 + FIX-011): the
                        # finding row, its scan verdict, interface attribution
                        # and scan_run_id all land in the SAME transaction as
                        # the ai_plan_runs checkpoint. Previously verdict +
                        # attribution + run_id were written only later by
                        # RealScanner._run_engine; a run that died between the
                        # checkpoint and that step (timeout / crash) — or a
                        # resume that skips the "completed" plan — left the
                        # finding permanently without a verdict (BUG-003).
                        upserted = await upsert_finding(
                            session, finding=f, sha=sha, scan_run_id=run_id,
                        )
                        if f.scan_verdict is not None:
                            await add_verdict(
                                session,
                                finding_id=upserted.finding_id,
                                verdict=f.scan_verdict.verdict,       # type: ignore[arg-type]
                                confidence=f.scan_verdict.confidence,  # type: ignore[arg-type]
                                layer="scan",
                                reasoning=f.scan_verdict.reasoning,
                                model=self._engine_name,
                            )
                        if f.interface_id is not None:
                            row = await session.get(
                                FindingRow, upserted.finding_id,
                            )
                            if row is not None:
                                row.interface_id = f.interface_id
                            await link_finding_to_interface(
                                session,
                                finding_id=upserted.finding_id,
                                interface_id=f.interface_id,
                                via="direct_handler",
                            )
                    await record_ai_plan_attempt(
                        session,
                        service_name=service_name, sha=sha,
                        engine_name=self._engine_name,
                        interface_id=plan.scope.interface_id,
                        category_name=plan.category.name,
                        prompt_version=plan.category.prompt_version,
                        findings_count=len(plan_findings),
                        outcome=outcome,
                        project=self._project,
                    )
                    await session.commit()
            except Exception:
                # Don't fail the whole scan if a single checkpoint write
                # crashes — just log it. Next resume will re-attempt
                # this plan, which is correct.
                logger.exception(
                    "AIEngine[%s]: plan checkpoint failed for "
                    "interface=%s category=%s",
                    self._engine_name, plan.scope.short_label,
                    plan.category.name,
                )

        # Per-scan LLM token accumulator (FEAT-009). Mutated from concurrent
        # per-plan tasks — safe because asyncio is single-threaded and each
        # `+=` runs without an intervening await. Reported on the ScanResult
        # so RealScanner can persist per-engine cost.
        usage_acc = {"input": 0, "output": 0, "model": None}

        async def run(plan: _InterfaceScanPlan) -> list[FindingInput]:
            async with sem:
                try:
                    plan_findings = await self._scan_one(
                        plan, service_ctx, service_name, usage_acc,
                    )
                except BaseException:
                    await checkpoint_plan(plan, [], outcome="failed")
                    raise
                await checkpoint_plan(plan, plan_findings, outcome="completed")
                return plan_findings

        # as_completed (instead of gather) lets us emit progress logs as
        # plans finish — important because each AI plan is 30-90s and a
        # 468-plan scan otherwise sits silent for an hour. Order of
        # results doesn't matter; the consumer just flattens them.
        start = time.monotonic()
        log_every = max(1, len(plans) // 20)  # ~20 progress lines per run
        completed = errors = findings_count = 0
        results: list[list[FindingInput] | BaseException] = []
        tasks = [asyncio.create_task(run(p)) for p in plans]
        for fut in asyncio.as_completed(tasks):
            try:
                plan_findings = await fut
                results.append(plan_findings)
                findings_count += len(plan_findings)
            except BaseException as exc:
                results.append(exc)
                errors += 1
            completed += 1
            if completed % log_every == 0 or completed == len(plans):
                elapsed = time.monotonic() - start
                rate = completed / elapsed if elapsed > 0 else 0.0
                remaining = len(plans) - completed
                eta = remaining / rate if rate > 0 else 0.0
                logger.info(
                    "AIEngine progress: %d/%d (%.0f%%) findings=%d errors=%d "
                    "elapsed=%.0fs eta=%.0fs",
                    completed, len(plans), 100 * completed / len(plans),
                    findings_count, errors, elapsed, eta,
                )

        findings: list[FindingInput] = []
        for r in results:
            if isinstance(r, BaseException):
                logger.exception("AIEngine: per-plan scan crashed: %s", r)
                continue
            findings.extend(r)

        return ScanResult(
            status="ok",
            findings=findings,
            input_tokens=usage_acc["input"] or None,
            output_tokens=usage_acc["output"] or None,
            model=usage_acc["model"],
            # When sha is set, checkpoint_plan already persisted findings +
            # scan verdicts + interface attribution + scan_run_id atomically,
            # so RealScanner must NOT re-persist (avoids double write). The
            # sha=None path (legacy/tests) skips checkpointing → leave False
            # so RealScanner still persists.
            persisted=sha is not None,
        )

    # ── internals ─────────────────────────────────────────────────

    async def _gather_context(
        self, service_name: str
    ) -> tuple[str, list[ServiceInterfaceRow]]:
        """Pull CLAUDE.md context + the service's interface rows from DB."""
        async with self._sessions() as session:
            ctx = await build_ai_context(
                session, service_name=service_name, sha=None,
                project=self._project,
            )
            rows = (await session.scalars(
                select(ServiceInterfaceRow)
                .where(
                    ServiceInterfaceRow.service_name == service_name,
                    ServiceInterfaceRow.project == self._project,
                )
                .order_by(ServiceInterfaceRow.id)
            )).all()
        return ctx, list(rows)

    async def _build_scopes(
        self, code_root: Path, interfaces: list[ServiceInterfaceRow]
    ) -> list[InterfaceScope]:
        scopes: list[InterfaceScope] = []
        for iface in interfaces:
            try:
                scope = await build_scope(
                    code_root, iface,
                    provider=self._call_graph,
                    max_chars=self._max_scope_chars,
                )
            except Exception as exc:
                logger.warning(
                    "AIEngine: scope assembly failed for interface %d (%s %s): %s",
                    iface.id, iface.http_method, iface.path, exc,
                )
                continue
            if not scope.code_bundle:
                # No code (e.g. handler file missing on disk) — skip
                continue
            # ADR-0015 §6: extend scope with cross-service Feign targets.
            if self._enable_cross_service:
                try:
                    await self._extend_with_cross_service(
                        scope, code_root, iface.service_name,
                    )
                except Exception:
                    logger.exception(
                        "AIEngine: cross-service extension failed for "
                        "interface %d (continuing with local scope only)",
                        iface.id,
                    )
            scopes.append(scope)
        return scopes

    async def _extend_with_cross_service(
        self,
        scope: InterfaceScope,
        code_root: Path,
        current_service: str,
    ) -> None:
        """If the scope's code calls Feign clients to other services,
        bundle the downstream interfaces' handler code into the scope.
        Modifies `scope.code_bundle` in place."""
        targets = await self._cross_service.resolve(
            code=scope.code_bundle, current_service=current_service,
            project=self._project,
        )
        if not targets:
            return

        appended_blocks: list[str] = []
        for t in targets:
            target_scope = await build_scope(
                # NOTE: target's code is in this SAME repo (Java monorepo
                # case) or in a separate pull (multi-repo). For Phase 1
                # we assume same code_root; multi-repo will need source
                # provider to pull target's code separately.
                code_root, t.target_interface,
                provider=self._call_graph,
                max_chars=self._max_scope_chars // 2,  # smaller budget per target
            )
            if not target_scope.code_bundle:
                continue
            block = (
                f"\n// ═══ CROSS-SERVICE TARGET ═══\n"
                f"// {current_service} → {t.target_service} via "
                f"{t.via_feign_interface}.{t.via_method}\n"
                f"// Target interface: {t.target_interface.http_method} "
                f"{t.target_interface.path}\n"
                f"\n{target_scope.code_bundle}\n"
            )
            appended_blocks.append(block)

        if not appended_blocks:
            return

        scope.code_bundle = (
            scope.code_bundle
            + "\n\n"
            + "\n".join(appended_blocks)
        )
        # Annotate scope (raw_output) — useful for finding provenance
        scope.reachable = list(scope.reachable)
        for t in targets:
            scope.reachable.append(
                ReachableMethod(
                    fqn=(
                        f"[cross-service via {t.via_feign_interface}."
                        f"{t.via_method}] {t.target_interface.handler or '?'}"
                    ),
                    file_path=t.target_interface.file_path or "",
                    start_line=t.target_interface.line_number or 1,
                    end_line=t.target_interface.line_number or 1,
                )
            )

    def _get_rules_block(self, category: HuntCategory) -> str:
        """Return the formatted rules block for a category, cached.

        Same category → same rules → same block across all interfaces in
        this scan, so cache after first build. Uses the category's own
        owasp/cwe/asvs refs when it carries them (DB-backed, editable);
        otherwise falls back to the name→CATEGORY_TO_QUERIES lookup
        (code-defined categories).
        """
        cached = self._rules_block_cache.get(category.name)
        if cached is not None:
            return cached
        if category.owasp_refs or category.cwes or category.asvs_chapters:
            rules = self._rules_registry.find_relevant(
                owasp=category.owasp_refs,
                cwes=category.cwes,
                asvs_chapters=category.asvs_chapters,
                max_rules=self._max_rules_per_category,
            )
        else:
            rules = self._rules_registry.find_relevant_to_category(
                category.name, max_rules=self._max_rules_per_category,
            )
        block = format_rules_block(rules, max_chars=self._max_rules_block_chars)
        self._rules_block_cache[category.name] = block
        return block

    async def _get_methodology_block(self, category: HuntCategory) -> str:
        """Return the formatted methodology block for a category, cached.

        Identical content across all interfaces under this category —
        appending it to system_prompt keeps the system-prompt prefix
        byte-stable, maximizing Claude prompt-cache hit rate (one cache
        write per category, then 38+ reads as the scan covers 39 interfaces).

        Token budget: if total skill content exceeds
        `_max_methodology_chars`, trim by lowest score first (skills
        are already sorted descending by DiskSkillLoader.select).
        """
        cached = self._methodology_cache.get(category.name)
        if cached is not None:
            return cached
        try:
            skills = await self._skill_loader.select(category=category)
        except Exception as exc:
            logger.warning(
                "AIEngine: skill_loader.select() failed for %s — %s; "
                "continuing without methodology",
                category.name, exc,
            )
            skills = []

        # Greedy trim by selection-order (already sorted by score desc).
        # Stop before exceeding the per-category char budget so the
        # final prompt stays under the model's context window.
        kept: list = []
        total_chars = 0
        for s in skills:
            entry_chars = len(s.body) + len(s.summary) + len(s.name) + 50
            if total_chars + entry_chars > self._max_methodology_chars:
                logger.info(
                    "AIEngine: methodology block for %s capped at %d chars "
                    "(%d/%d skills kept)",
                    category.name, self._max_methodology_chars,
                    len(kept), len(skills),
                )
                break
            kept.append(s)
            total_chars += entry_chars
        block = format_methodology_block(kept)
        self._methodology_cache[category.name] = block
        return block

    async def _scan_one(
        self,
        plan: _InterfaceScanPlan,
        service_ctx: str,
        service_name: str,
        usage_acc: dict | None = None,
    ) -> list[FindingInput]:
        # Pull category-relevant rules from the registry (cached per
        # category — same set across all interfaces in this run).
        rules_block = self._get_rules_block(plan.category)

        # Inject methodology guidance (task #162). Same skill set
        # across all interfaces under this category → cached + cheap
        # via Claude prompt cache (stable system prompt prefix).
        methodology = await self._get_methodology_block(plan.category)
        # Substitute the TECH_STACK token with the service's actual stack
        # (e.g. "Python FastAPI", "Go chi"). Done as `.replace` rather
        # than `.format` so literal `{`/`}` chars inside the precomputed
        # prompt (JSON schema example) don't choke.
        from .categories import TECH_STACK_TOKEN
        tech_stack = (self._tech_stack or "Java Spring")
        system_prompt = plan.category.system_prompt.replace(
            TECH_STACK_TOKEN, tech_stack,
        )
        if methodology:
            system_prompt = system_prompt + "\n\n" + methodology

        # Format the per-category prompt with scope's code bundle.
        # The user_prompt_template historically expects {file_path} and
        # {code}; we pass the scope's handler file as file_path and the
        # assembled bundle as code. The interface metadata is also
        # included in the bundle's header lines.
        user = plan.category.user_prompt_template.format(
            service_context=service_ctx,
            file_path=plan.scope.file_path,
            code=plan.scope.code_bundle,
            rules_block=rules_block,
        )
        result = await self._client.complete(
            system=system_prompt,
            user=user,
        )
        accumulate_usage(
            usage_acc,
            getattr(result, "input_tokens", None),
            getattr(result, "output_tokens", None),
            getattr(result, "model", None),
        )
        if result.failed:
            logger.warning(
                "AIEngine: LLM call failed for interface=%s category=%s — %s",
                plan.scope.short_label, plan.category.name, result.failure_reason,
            )
            return []

        parsed = parse_json_response(result.text)
        if parsed is None:
            logger.warning(
                "AIEngine: non-JSON output for interface=%s category=%s — %r",
                plan.scope.short_label, plan.category.name, result.text[:200],
            )
            return []

        findings = self._parse_findings(parsed, plan, service_name)

        # Adversarial verification — if enabled, every detected finding
        # gets a second LLM pass that tries to REFUTE it. Surviving
        # findings are persisted; refuted ones are dropped (task #179).
        if findings and self._verify_enabled:
            from .verifier import verify_finding
            survivors: list[FindingInput] = []
            # Selective verify (FEAT-023): only severities in this set get the
            # refutation pass; others are kept as-is (no scan verdict).
            # Per-project effective value resolved in scan() (FEAT-027).
            allowed_sev = {
                s.strip().upper()
                for s in self._verify_severities.split(",")
                if s.strip()
            }
            # The code excerpt is already prepared on the scope — reuse
            # so we don't pay re-formatting per finding.
            code_excerpt = plan.scope.code_bundle
            for f in findings:
                if allowed_sev and (f.severity or "").upper() not in allowed_sev:
                    # Below the verify-severity policy — keep without a
                    # second pass (parity with verify-off for this finding).
                    survivors.append(f)
                    continue
                vr = await verify_finding(
                    self._client,
                    engine=self._engine_name,
                    rule_id=f.rule_id,
                    severity=f.severity,
                    file_path=f.file_path or "",
                    line_number=f.line_number,
                    cwe_id=f.cwe_id,
                    message=f.message or "",
                    code=code_excerpt,
                    service_context=service_ctx,
                )
                accumulate_usage(
                    usage_acc, vr.input_tokens, vr.output_tokens, vr.model,
                )
                if vr.refuted and vr.confidence in ("high", "medium"):
                    logger.info(
                        "AIEngine: refuted by verifier — rule=%s file=%s:%s "
                        "(confidence=%s) reason=%s",
                        f.rule_id, f.file_path, f.line_number,
                        vr.confidence, vr.reason[:150],
                    )
                    continue
                # Carry the verifier verdict to RealScanner, which writes it
                # to finding_verdicts(layer="scan") after upsert — single
                # source of truth (replaces the old raw_output['verifier']).
                f.scan_verdict = ScanVerdictInput(
                    verdict="false_positive" if vr.refuted else "true_positive",
                    confidence=vr.confidence,
                    reasoning=vr.reason,
                )
                survivors.append(f)
            return survivors

        return findings

    def _parse_findings(
        self,
        parsed: dict,
        plan: _InterfaceScanPlan,
        service_name: str,
    ) -> list[FindingInput]:
        raw_findings = parsed.get("findings") or []
        if not isinstance(raw_findings, list):
            return []

        out: list[FindingInput] = []
        for item in raw_findings:
            if not isinstance(item, dict):
                continue
            try:
                rule_id = str(item.get("rule_id") or f"ai/{plan.category.name}/unknown")
                severity = str(item.get("severity") or "MEDIUM").upper()
                if severity not in ("HIGH", "MEDIUM", "LOW", "CRITICAL"):
                    severity = "MEDIUM"
                line = item.get("line_number")
                line_number = int(line) if line is not None else None
                message = item.get("message")
                cwe = item.get("cwe_id")

                out.append(FindingInput(
                    service_name=service_name,
                    project=self._project,
                    engine=self._engine_name,
                    rule_id=rule_id,
                    severity=severity,
                    # AI reports line within the assembled bundle's slice;
                    # we tag the file_path as the handler's file. For
                    # multi-file scopes (when CodeQL provider lands), this
                    # could be refined.
                    file_path=plan.scope.file_path,
                    line_number=line_number,
                    message=message if isinstance(message, str) else None,
                    cwe_id=cwe if isinstance(cwe, str) else None,
                    # Per-interface AI naturally knows which interface
                    # this finding belongs to. ADR-0015 §4: stamp it here
                    # so RealScanner doesn't fall back to L2 heuristic.
                    interface_id=plan.scope.interface_id,
                    raw_output={
                        "category": plan.category.name,
                        "prompt_version": plan.category.prompt_version,
                        "interface_handler": plan.scope.handler_fqn,
                        "interface_label": plan.scope.short_label,
                        "scope_truncated": plan.scope.truncated,
                        "raw": item,
                    },
                ))
            except (TypeError, ValueError) as exc:
                logger.warning(
                    "AIEngine: dropped malformed finding %r: %s", item, exc
                )
                continue
        return out
