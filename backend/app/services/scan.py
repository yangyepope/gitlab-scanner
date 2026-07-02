"""Production ScannerFn — wires source pull, extractors, knowledge ingest,
scan engines (Semgrep et al), and DB writers into one end-to-end pass per
ServiceChange.

Replaces `_default_mock_scanner` in app.main. Operates on the existing
contracts:

  ServiceChange
    → fetch source
    → run extractors  (Spring / Feign)
    → write structural data
    → run scan engines (Semgrep, …)
    → attribute findings to interfaces (L2 containment)
    → write findings
    → run knowledge ingestion

Failure modes:
  - Source fetch fails (rate-limited, repo too large, auth) → the scan
    task ends FAILED; ScanCoordinator records the error.
  - Extractor / structural-write failure → whole transaction rolls back.
  - Engine failure (timeout, crash, malformed output) → engine result
    has status != "ok", we log + continue. ADR-0012 §5: failure isolated.
  - Knowledge ingestion failure (OSError / SQLAlchemyError) → logged but
    doesn't abort the scan (additive context, not load-bearing).
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Protocol, TYPE_CHECKING

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import settings
from app.models import ServiceChange
from app.services.dispatch import (
    ExtractorRegistry,
    build_default_registry,
    detect_languages,
)
from app.services.engines import (
    AIEngine,
    CodeQLEngine,
    DependencyCheckEngine,
    SemgrepEngine,
    SpotBugsEngine,
    TrivyEngine,
    TrufflehogEngine,
)
from app.services.engines.ai import (
    CodeQLCallGraphProvider,
    FallbackCallGraphProvider,
    LanguageAwareCallGraphProvider,
    MemoryCallGraphProvider,
    StubCallGraphProvider,
    build_ai_client,
)
from app.services.engines.ai.categories import OWASP_LLM_TOP10
from app.services.engines.ai.skills import default_skill_loader
from app.services.engines.codeql_database import default_builder
from app.services.engines.java_build import default_java_builder
from app.services.extractors import (
    ExtractedFeignInterface,
    ExtractedInterface,
    FeignExtractor,
    SpringExtractor,
    upsert_feign_interfaces,
    upsert_interfaces,
)
from app.services.findings import (
    FindingReviewer,
    add_verdict,
    attribute,
    build_interface_index,
    corroborate,
    link_finding_to_interface,
    upsert_finding,
)
from app.services.dependency_analyzer import (
    analyze_missing_snapshots,
    log_dependency_report,
)
from app.services.gitlab.artifact_discovery import ArtifactDiscovery
from app.services.knowledge import KnowledgeIngestor

if TYPE_CHECKING:
    from app.services.risk import InterfaceRiskClassifier

logger = logging.getLogger(__name__)


class SourceFetcher(Protocol):
    """Anything that fetches a ServiceChange's code to a local directory."""

    async def fetch_service(self, sc: ServiceChange) -> Path: ...


class ScanEngine(Protocol):
    """Minimal engine surface — see app.services.engines for the shape."""

    async def scan(self, code_root: Path, *, service_name: str, sha: str | None = None): ...


class RealScanner:
    """End-to-end scanner: source → extract → engines → DB.

    Dependencies are injected so tests can substitute a local-directory
    source, an in-memory SQLite session factory, a stub classifier, and
    a stub engine.
    """

    def __init__(
        self,
        *,
        source: SourceFetcher,
        session_factory: async_sessionmaker[AsyncSession],
        knowledge_ingestor: KnowledgeIngestor | None = None,
        risk_classifier: "InterfaceRiskClassifier | None" = None,
        engines: list[ScanEngine] | None = None,
        registry: ExtractorRegistry | None = None,
        reviewer: "FindingReviewer | None" = None,
    ) -> None:
        self._source = source
        self._sessions = session_factory
        self._knowledge = knowledge_ingestor or KnowledgeIngestor()
        # Lazy default-construct so importing scan.py doesn't pull the
        # risk package (which lazy-imports the AI client) at import time.
        if risk_classifier is None:
            from app.services.risk import InterfaceRiskClassifier as _IRC
            risk_classifier = _IRC()
        self._risk_classifier = risk_classifier
        # ADR-0015 §2: extractor dispatch via registry, not hard-coded.
        # Existing Java behavior is preserved by `build_default_registry()`.
        self._registry = registry or build_default_registry()
        # AI engine needs DB access (for CLAUDE.md + interface list).
        # Wire it with the same session factory so its query path is
        # consistent with the rest of the scanner.
        # ADR-0015 §7: AI dual pass (Sonnet primary + Opus deep) for
        # cross-model corroboration. Findings from each pass land as
        # separate `engine` rows so cross-pass agreement raises confidence
        # in the post-processing layer.
        # `_build_default_engines` also builds the post-process FindingReviewer
        # (DISC-002) so it can SHARE the call-graph provider instance — the
        # graph indexed during the AI scan is reused, not rebuilt.
        if engines is not None:
            self._engines = engines
            self._reviewer = reviewer
        else:
            built_engines, built_reviewer = self._build_default_engines(
                session_factory
            )
            self._engines = built_engines
            self._reviewer = reviewer if reviewer is not None else built_reviewer

    @staticmethod
    def _build_default_engines(
        session_factory: async_sessionmaker[AsyncSession],
    ) -> "tuple[list[ScanEngine], FindingReviewer]":
        # ADR-0015 §5: one shared CodeQL DB builder powers both the
        # call-graph provider (AI scope) AND the security-suite engine
        # (CodeQLEngine) — we never build the DB twice for the same
        # service. Same pattern for the Java build runner: SpotBugsEngine
        # and any future SCA engine share its `target/classes` output.
        builder = default_builder()
        java_builder = default_java_builder()
        # ADR-0015 §5 + ADR-0016 follow-up: per-language call-graph
        # dispatch. DISC option C: codebase-memory is the PRIMARY Java
        # call-graph source (fast, no DB build, multi-language); CodeQL is
        # the fallback, then whole-file Stub. Each tier degrades to [] on
        # missing-binary/timeout/failure, so the chain self-heals without a
        # manual switch. Non-Java languages keep the Stub default until
        # their own providers land.
        java_provider = FallbackCallGraphProvider(
            primary=MemoryCallGraphProvider(),
            secondary=FallbackCallGraphProvider(
                primary=CodeQLCallGraphProvider(language="java", builder=builder),
                secondary=StubCallGraphProvider(),
            ),
        )
        call_graph_provider = LanguageAwareCallGraphProvider(
            providers={
                "java":   java_provider,
                "kotlin": java_provider,   # CodeQL bundles Kotlin under java
            },
            default=StubCallGraphProvider(),
        )

        engines_list: list[ScanEngine] = [
            SemgrepEngine(),
            TrivyEngine(),
            # Trufflehog — deep secrets scan (800+ detectors, optional
            # live credential verification). Sits alongside Trivy's
            # shallow secret detection; cross-engine corroboration
            # (ADR-0016) groups any overlaps into HIGH confidence.
            TrufflehogEngine(),
            # OWASP Dependency-Check — CVE scanner for dependency
            # manifests. Complements Trivy's vuln scanner with stronger
            # Java/Maven coverage (NVD CPE matching + Sonatype OSS Index).
            # Skipped automatically when no dependency manifest detected.
            DependencyCheckEngine(),
            # CodeQL security suite — second consumer of the shared DB.
            # Auto-detects languages per service; falls back to skipped
            # when codeql binary is absent (CODEQL_OPTIONAL=true).
            CodeQLEngine(builder=builder),
            # SpotBugs + Find-Sec-Bugs — Java bytecode SAST. Triggers a
            # compile via JavaBuildRunner first; degrades to skipped on
            # any non-Java repo or compile failure.
            SpotBugsEngine(build_runner=java_builder),
            AIEngine(
                session_factory=session_factory,
                engine_name="ai_sonnet",
                client=build_ai_client(model=settings.AI_ENGINE_MODEL),
                call_graph=call_graph_provider,
                skill_loader=default_skill_loader(),
                extra_categories_if_llm=OWASP_LLM_TOP10,
            ),
        ]
        if settings.AI_ENGINE_DUAL_PASS:
            engines_list.append(AIEngine(
                session_factory=session_factory,
                engine_name="ai_opus",
                client=build_ai_client(model=settings.AI_ENGINE_OPUS_MODEL),
                call_graph=call_graph_provider,
                skill_loader=default_skill_loader(),
                extra_categories_if_llm=OWASP_LLM_TOP10,
            ))
        # Post-process finding reviewer (DISC-002) — shares the same
        # `call_graph_provider` so reachability reuses the AI scan's graph.
        reviewer = FindingReviewer(
            session_factory=session_factory,
            client=build_ai_client(model=settings.AI_FINDING_REVIEW_MODEL),
            call_graph=call_graph_provider,
        )
        return engines_list, reviewer

    async def __call__(self, sc: ServiceChange) -> None:
        service_name = sc.service.name
        sha = sc.event.after_sha

        logger.info(
            "scan start — service=%s sha=%s files=%d",
            service_name, sha[:8], len(sc.scoped_files),
        )

        # ── Resume checkpoint setup (task #174) ─────────────────────────
        # Open a scan_runs row for this (service, sha). If a prior run
        # crashed mid-flight, reuse its row + load its `engines_completed`
        # / `phases_completed` so we skip those steps. AIEngine has its
        # own per-plan resume via `ai_plan_runs` — orthogonal layer.
        from app.services.scan_resume import (
            close_run, mark_engine_done, mark_phase_done, open_or_resume_run,
        )
        try:
            async with self._sessions() as session:
                resume = await open_or_resume_run(
                    session, service_name=service_name, sha=sha,
                )
                await session.commit()
        except SQLAlchemyError:
            logger.exception(
                "scan resume: failed to open run row — proceeding "
                "without checkpoint support",
            )
            resume = None

        code_root = await self._source.fetch_service(sc)

        # ── Language detection + extractor dispatch (ADR-0015 §2) ──
        # Use manifest's declared language as tiebreaker; auto-detect for
        # everything else. Each registered extractor whose language is in
        # the detection result runs.
        declared = (
            sc.service.language if isinstance(sc.service.language, str) else None
        )
        detection = detect_languages(code_root, declared=declared)
        unsupported = self._registry.unsupported_languages(detection)
        if unsupported:
            logger.warning(
                "scan: service=%s has detected languages with no extractor: %s "
                "(Semgrep / Trivy / etc still run; interface inventory + "
                "per-interface AI skip these)",
                service_name, unsupported,
            )

        interfaces: list[ExtractedInterface] = []
        feign_interfaces: list[ExtractedFeignInterface] = []
        for key, extractor in self._registry.dispatch_for(detection):
            # No try/except here: extractor crashes are programming bugs;
            # they should bubble up and abort the scan rather than mask
            # silent data loss. Operational read failures (OSError on a
            # specific file) are handled INSIDE each extractor with skip+log.
            extracted = extractor.extract(code_root)
            for item in extracted:
                if isinstance(item, ExtractedFeignInterface):
                    feign_interfaces.append(item)
                elif isinstance(item, ExtractedInterface):
                    interfaces.append(item)
                else:
                    logger.warning(
                        "scan extractor %s produced unknown item type %s — dropped",
                        key, type(item).__name__,
                    )

        # ── LLM extraction gap-fill (opt-in) ───────────────────────────
        # Recover routes the regex extractors miss (inherited/custom/router
        # registration). Runs only on suspicious-gap files; merges into the
        # regex set with regex winning on conflict. Failure → regex-only.
        if settings.LLM_EXTRACTION_GAPFILL_ENABLED:
            try:
                from app.services.extractors.llm_gapfill import (
                    LLMInterfaceGapFiller,
                    merge_interfaces,
                )
                gapfiller = LLMInterfaceGapFiller()
                if gapfiller.client.is_configured():
                    extra = await gapfiller.gapfill(
                        code_root, regex_interfaces=interfaces,
                    )
                    interfaces = merge_interfaces(interfaces, extra)
            except Exception:
                logger.exception(
                    "scan: LLM extraction gap-fill failed for service=%s "
                    "(continuing with regex-only interfaces)",
                    service_name,
                )

        async with self._sessions() as session:
            try:
                iface_report = await upsert_interfaces(
                    session,
                    service_name=service_name,
                    sha=sha,
                    interfaces=interfaces,
                )
                feign_report = await upsert_feign_interfaces(
                    session,
                    service_name=service_name,
                    sha=sha,
                    feign_interfaces=feign_interfaces,
                )
                await session.commit()
            except Exception:
                await session.rollback()
                raise

        logger.info(
            "scan extract+write done — service=%s "
            "interfaces(ins=%d upd=%d del=%d) "
            "feign(ins=%d upd=%d del=%d methods=%d)",
            service_name,
            iface_report.inserted, iface_report.updated, iface_report.deleted_stale,
            feign_report.interfaces_inserted, feign_report.interfaces_updated,
            feign_report.interfaces_deleted_stale, feign_report.methods_written,
        )

        # ── Pre-scan dependency analysis (task #166 layer 1) ────────────
        # Detect missing internal SNAPSHOT deps from another repo (the
        # tap-client problem). Operator sees a prominent warning naming
        # the absent jar; the scan proceeds with degraded coverage for
        # affected modules rather than silently failing.
        try:
            dep_report = analyze_missing_snapshots(code_root)
            log_dependency_report(dep_report, service_name)
        except Exception as exc:
            # Non-fatal — analyzer errors shouldn't block engines.
            logger.warning(
                "dependency analysis crashed for service=%s — %s",
                service_name, exc,
            )
            dep_report = None

        # ── Layer 2: GitLab artifact discovery ───────────────────────────
        # For each missing SNAPSHOT (Layer 1 result), ask GitLab "which
        # repo produces this artifact?" so the operator knows what to
        # scan first. Discovery only — auto-queue is Layer 3.
        if (
            dep_report is not None
            and dep_report.has_missing
            and settings.GITLAB_ACCESS_TOKEN
        ):
            try:
                discovery = ArtifactDiscovery(
                    gitlab_url=settings.GITLAB_URL,
                    access_token=settings.GITLAB_ACCESS_TOKEN,
                    group_namespace=settings.GITLAB_DISCOVERY_GROUP,
                )
                for miss in dep_report.missing:
                    producer = await discovery.find_producer_repo(
                        group_id=miss.group_id,
                        artifact_id=miss.artifact_id,
                    )
                    if producer is None:
                        logger.warning(
                            "  ↳ producer repo: not found for %s "
                            "(check GitLab access token scope or set "
                            "GITLAB_DISCOVERY_GROUP)",
                            miss.coordinate,
                        )
                    else:
                        logger.warning(
                            "  ↳ producer repo: %s (project_id=%d, "
                            "branch=%s, via=%s) — scan this first to "
                            "populate maven-cache",
                            producer.project_path, producer.project_id,
                            producer.default_branch, producer.discovered_via,
                        )
            except Exception as exc:
                logger.warning(
                    "artifact discovery crashed for service=%s — %s",
                    service_name, exc,
                )

        # ── Knowledge ingest (MUST run BEFORE engines) ─────────────────
        # AIEngine reads service knowledge from DB at scan time via
        # build_ai_context(). If knowledge ingest runs AFTER engines,
        # AI never sees the freshly-discovered business docs (in-memory
        # SQLite dies with the scan; persistent PG only catches up next
        # scan). Soft-failure: errors here don't abort the scan.
        # Resume: skip if a prior run finished knowledge for this SHA.
        if resume is not None and resume.phase_done("knowledge"):
            logger.info(
                "scan resume: skipping knowledge ingest (already done "
                "for service=%s sha=%s)",
                service_name, sha[:8],
            )
        else:
            try:
                async with self._sessions() as session:
                    kb_report = await self._knowledge.ingest(
                        session,
                        service_name=service_name,
                        sha=sha,
                        code_root=code_root,
                        path_in_repo=".",
                    )
                    await session.commit()
                logger.info(
                    "scan knowledge done — service=%s "
                    "convention=%d candidates=%d ai_kept=%d",
                    service_name,
                    kb_report.convention_count,
                    kb_report.candidate_count,
                    kb_report.ai_context_count,
                )
                if resume is not None:
                    async with self._sessions() as session:
                        await mark_phase_done(
                            session, run_id=resume.run_id, phase="knowledge",
                        )
                        await session.commit()
                    resume.phases_completed.add("knowledge")
            except (OSError, SQLAlchemyError):
                logger.exception(
                    "scan knowledge ingest failed for service=%s "
                    "(continuing — AI engines will run with empty context)",
                    service_name,
                )

        # ── Interface risk classification (BEFORE engines) ─────────────
        # Fills ServiceInterfaceRow.risk_level/sensitivity/op_type/
        # business_summary so the AI engine prompt + UI can prioritize
        # high-risk endpoints. Rule-prefilter handles error-page/infra
        # endpoints with zero tokens; the rest get one cheap LLM call.
        # Soft-failure + per-interface resume (interface_risk_runs).
        if not settings.INTERFACE_RISK_CLASSIFY_ENABLED:
            logger.info("scan: interface risk classification disabled by config")
        elif resume is not None and resume.phase_done("interface_risk_classification"):
            logger.info(
                "scan resume: skipping risk classification (already done "
                "for service=%s sha=%s)",
                service_name, sha[:8],
            )
        else:
            try:
                async with self._sessions() as session:
                    risk_report = await self._risk_classifier.classify(
                        session,
                        service_name=service_name,
                        sha=sha,
                        code_root=code_root,
                    )
                    await session.commit()
                logger.info(
                    "scan risk classification done — service=%s "
                    "total=%d classified=%d skipped_resume=%d failed=%d",
                    service_name,
                    risk_report.total,
                    risk_report.classified,
                    risk_report.skipped_resume,
                    risk_report.failed,
                )
                if resume is not None:
                    async with self._sessions() as session:
                        await mark_phase_done(
                            session, run_id=resume.run_id,
                            phase="interface_risk_classification",
                        )
                        await session.commit()
                    resume.phases_completed.add("interface_risk_classification")
            except (OSError, SQLAlchemyError):
                logger.exception(
                    "scan risk classification failed for service=%s "
                    "(continuing — engines run without risk_level)",
                    service_name,
                )

        # ── Scan engines (parallel-able, failure-isolated per ADR-0012 §5) ──
        # Phase 1 runs them sequentially — they're CPU-bound subprocesses
        # so concurrency gains are limited and serial keeps logs readable.
        # Resume: skip engines already in `resume.engines_completed`.
        for engine in self._engines:
            engine_name = getattr(engine, "engine_name", None) or type(engine).__name__
            if resume is not None and resume.engine_done(engine_name):
                logger.info(
                    "scan resume: skipping engine %s (already done in "
                    "prior run for service=%s sha=%s)",
                    engine_name, service_name, sha[:8],
                )
                continue
            await self._run_engine(
                engine, code_root, service_name, sha,
                tech_stack=_format_tech_stack(sc.service),
            )
            if resume is not None:
                try:
                    async with self._sessions() as session:
                        await mark_engine_done(
                            session,
                            run_id=resume.run_id,
                            engine_class_name=engine_name,
                        )
                        await session.commit()
                    resume.engines_completed.add(engine_name)
                except SQLAlchemyError:
                    logger.exception(
                        "scan resume: failed to mark engine %s done",
                        engine_name,
                    )

        # ── Cross-engine corroboration (ADR-0016) ──────────────────────
        # Group findings that ≥2 engines hit at the same file/line/CWE.
        # Soft-failure: errors here don't abort the scan, since the
        # findings themselves are already persisted.
        try:
            async with self._sessions() as session:
                report = await corroborate(
                    session, service_name=service_name,
                )
                await session.commit()
            logger.info(
                "scan corroboration done — service=%s findings=%d "
                "groups=%d high=%d cross_type=%d",
                service_name,
                report.findings_seen, report.groups_created,
                report.high_confidence_groups, report.cross_type_groups,
            )
        except SQLAlchemyError:
            logger.exception(
                "scan corroboration failed for service=%s "
                "(continuing — findings already written)",
                service_name,
            )

        # ── AI finding review (post-process FP filter — DISC-002) ───────
        # Re-judge tool-engine SAST findings with call-graph reachability +
        # the adversarial refutation prompt; write post_process verdicts and
        # confidence-tier auto-close high-confidence FPs. Runs only when
        # globally enabled OR this scan opted in via sc.review_findings.
        # Soft-failure like corroboration — findings are already persisted,
        # so a review error must not abort the scan. CancelledError
        # (supersession) is BaseException, so it propagates past `except
        # Exception` and cancels the scan as intended.
        if self._reviewer is not None:
            try:
                report = await self._reviewer.review(
                    service_name=service_name,
                    code_root=code_root,
                    review_override=sc.review_findings,
                )
                if report.enabled:
                    logger.info(
                        "scan finding-review done — service=%s reviewed=%d "
                        "fp=%d closed=%d",
                        service_name, report.reviewed,
                        report.false_positive, report.closed,
                    )
            except Exception:
                logger.exception(
                    "finding review failed for service=%s "
                    "(continuing — findings already written)",
                    service_name,
                )

        # ── Close the scan_runs row (task #174) ─────────────────────────
        # Marks 'status=completed'; next scan of same (service, sha)
        # starts a fresh run (no resume rows match the predicate).
        if resume is not None:
            try:
                async with self._sessions() as session:
                    await close_run(
                        session, run_id=resume.run_id, status="completed",
                    )
                    await session.commit()
            except SQLAlchemyError:
                logger.exception(
                    "scan resume: failed to close run %d",
                    resume.run_id,
                )

    async def _run_engine(
        self,
        engine: ScanEngine,
        code_root: Path,
        service_name: str,
        sha: str,
        tech_stack: str | None = None,
    ) -> None:
        """Run one engine + attribute its findings + upsert to DB.

        Engines never raise (they return a ScanResult with a status
        field) — so this method's own try/except only catches DB issues
        during the attribution + upsert step.
        """
        engine_name = type(engine).__name__
        try:
            result = await engine.scan(
                code_root, service_name=service_name, sha=sha,
                tech_stack=tech_stack,
            )
        except Exception:
            logger.exception(
                "scan engine %s raised unexpectedly for service=%s "
                "(continuing — other engines + downstream proceed)",
                engine_name, service_name,
            )
            return

        if result.status != "ok":
            logger.warning(
                "scan engine %s returned status=%s message=%s (skipping its findings)",
                engine_name, result.status, result.message,
            )
            return

        if not result.findings:
            logger.info(
                "scan engine %s produced 0 findings for service=%s",
                engine_name, service_name,
            )
            return

        try:
            async with self._sessions() as session:
                # Two attribution paths (ADR-0015 §1):
                #
                #   - Tool engines (Semgrep / CodeQL / Trivy / Trufflehog / ...)
                #     emit findings with file:line but no interface_id.
                #     Use L2 containment heuristic.
                #
                #   - AI per-interface engine emits findings with
                #     `finding.interface_id` already set (it knows which
                #     interface it was scanning). Use that directly + write
                #     the N:M link with via="direct_handler".
                index = await build_interface_index(session, service_name)
                attributed = 0
                for f in result.findings:
                    if f.interface_id is not None:
                        # Engine-supplied attribution (typically AI per-interface)
                        iface_id = f.interface_id
                        via = "direct_handler"
                    else:
                        # Tool engine — derive via L2 containment
                        iface_id = attribute(f, index)
                        via = "direct_handler"   # L2 implies finding is in handler body

                    outcome = await upsert_finding(
                        session, finding=f, sha=sha,
                    )
                    # Scan-layer verifier verdict (AI engine) → finding_verdicts.
                    # Single source of truth alongside post_process verdicts;
                    # replaces the legacy raw_output['verifier'] blob.
                    if f.scan_verdict is not None:
                        await add_verdict(
                            session,
                            finding_id=outcome.finding_id,
                            verdict=f.scan_verdict.verdict,       # type: ignore[arg-type]
                            confidence=f.scan_verdict.confidence,  # type: ignore[arg-type]
                            layer="scan",
                            reasoning=f.scan_verdict.reasoning,
                            model=engine_name,
                        )
                    if iface_id is not None:
                        from app.db.models import FindingRow
                        row = await session.get(FindingRow, outcome.finding_id)
                        if row is not None:
                            row.interface_id = iface_id
                            attributed += 1
                        # Also record N:M link (ADR-0015 §12) so multi-
                        # interface findings can be tracked correctly.
                        await link_finding_to_interface(
                            session,
                            finding_id=outcome.finding_id,
                            interface_id=iface_id,
                            via=via,
                        )
                await session.commit()

            logger.info(
                "scan engine %s done — service=%s findings=%d attributed=%d",
                engine_name, service_name, len(result.findings), attributed,
            )
        except SQLAlchemyError:
            logger.exception(
                "scan engine %s findings DB write failed for service=%s",
                engine_name, service_name,
            )



# ── helpers ──────────────────────────────────────────────────────────


def _format_tech_stack(service) -> str | None:
    """Build a 1-2 word tech-stack label from the manifest Service.

    Used by AIEngine to substitute the __TECH_STACK__ token in category
    prompts — same 22 categories adapt across Java/Python/Go/etc.
    Falls back to None when language is unknown — AIEngine then keeps
    its built-in default ("Java Spring") for back-compat with services
    that pre-date the manifest language field.
    """
    lang = service.language if isinstance(service.language, str) else None
    if not lang or lang == "unknown":
        return None
    fw = (service.framework or "").strip()
    label = _titlecase(lang)
    if fw:
        label = f"{label} {_titlecase(fw)}"
    return label


def _titlecase(s: str) -> str:
    """'spring-boot' → 'Spring Boot'; 'fastapi' → 'Fastapi'."""
    return " ".join(
        part.capitalize() for part in s.replace("_", "-").split("-") if part
    )

