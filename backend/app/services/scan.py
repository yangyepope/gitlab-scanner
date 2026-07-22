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
import asyncio
import contextlib
import time
from pathlib import Path
from typing import Protocol, TYPE_CHECKING

from sqlalchemy import update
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
    BanditEngine,
    CodeQLEngine,
    DependencyCheckEngine,
    GitleaksEngine,
    RetireEngine,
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
    OutboundCallExtractor,
    SpringExtractor,
    upsert_feign_interfaces,
    upsert_interfaces,
    upsert_outbound_calls,
)
from app.services.cross_link import compute_cross_links, detect_app_name
from app.db import ServiceRecordRow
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
    from app.services.engines._base import ScanResult
    from app.services.profiling import SystemProfileBuilder

logger = logging.getLogger(__name__)


class SourceFetcher(Protocol):
    """Anything that fetches a ServiceChange's code to a local directory."""

    async def fetch_service(self, sc: ServiceChange) -> Path: ...


class ScanEngine(Protocol):
    """Minimal engine surface — see app.services.engines for the shape."""

    async def scan(
        self, code_root: Path, *, service_name: str, sha: str | None = None,
        run_id: int | None = None, project: str = "default",
    ): ...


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
        profile_builder: "SystemProfileBuilder | None" = None,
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
        # System-profile builder (系统画像) — same lazy pattern as risk: the
        # profiling package lazy-imports the AI client, so keep scan.py import
        # cheap. Runs as the final scan stage (see _scan_body).
        if profile_builder is None:
            from app.services.profiling import SystemProfileBuilder as _SPB
            profile_builder = _SPB()
        self._profile_builder = profile_builder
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
            # Bandit — Python-specific SAST (B-code checks + CWE tags).
            # Complements Semgrep's generic pack; auto-skips non-Python repos.
            BanditEngine(),
            # Trufflehog — deep secrets scan (800+ detectors, optional
            # live credential verification). Sits alongside Trivy's
            # shallow secret detection; cross-engine corroboration
            # (ADR-0016) groups any overlaps into HIGH confidence.
            TrufflehogEngine(),
            # Gitleaks — secrets scanner with a different rule engine than
            # Trufflehog; both emit CWE-798 so corroboration (ADR-0016)
            # groups agreements and lowers each tool's false-negative rate.
            GitleaksEngine(),
            # OWASP Dependency-Check — CVE scanner for dependency
            # manifests. Complements Trivy's vuln scanner with stronger
            # Java/Maven coverage (NVD CPE matching + Sonatype OSS Index).
            # Skipped automatically when no dependency manifest detected.
            DependencyCheckEngine(),
            # Retire.js — known-vulnerable JS/Node deps, incl. vendored
            # front-end libs that lockfile scanners miss. Auto-skips when
            # no JS present or Node.js is absent. Corroborates on CVE.
            RetireEngine(),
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
        from app.services.scan_resume import open_or_resume_run
        try:
            async with self._sessions() as session:
                resume = await open_or_resume_run(
                    session, service_name=service_name, sha=sha,
                    event=sc.event,   # 落触发来源(仅开新行时生效)
                    project=sc.service.project or "default",
                )
                await session.commit()
        except SQLAlchemyError:
            logger.exception(
                "scan resume: failed to open run row — proceeding "
                "without checkpoint support",
            )
            resume = None

        # ── Heartbeat (FEAT-010) ────────────────────────────────────────
        # A background beater refreshes scan_runs.last_heartbeat while the
        # scan runs, so the stale-run sweeper can tell "alive but slow" from
        # "process died". MUST be cancelled on ANY exit (return / exception /
        # supersession CancelledError) — a leaked beater would keep a dead
        # run's heartbeat fresh and the sweeper would never reclaim it.
        beater = None
        if resume is not None:
            beater = asyncio.create_task(self._heartbeat_loop(resume.run_id))
        try:
            await self._scan_body(sc, resume)
        except asyncio.CancelledError:
            # Supersession: leave the row 'running' — the superseding trigger
            # aborts it, and the heartbeat sweeper reclaims it if orphaned.
            raise
        except Exception:
            # A fatal scan error (e.g. source fetch 404) must mark the run
            # 'failed' NOW. Otherwise it sits 'running' showing its last stage
            # until the 30-min heartbeat sweeper flips it to 'timed_out' —
            # which reads as a hang in the console. current_stage is preserved
            # (close_run keeps it on non-completed) so the UI shows where it
            # died. Best-effort: a DB error here must not mask the original.
            if resume is not None:
                from app.services.scan_resume import close_run
                try:
                    async with self._sessions() as session:
                        await close_run(
                            session, run_id=resume.run_id, status="failed",
                        )
                        await session.commit()
                except SQLAlchemyError:
                    logger.exception(
                        "scan: failed to mark run %s as failed", resume.run_id,
                    )
            raise
        finally:
            if beater is not None:
                beater.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await beater

    async def _heartbeat_loop(self, run_id: int) -> None:
        """Refresh the run's last_heartbeat every interval until cancelled.

        A DB hiccup on one beat only warns — the loop keeps going so a
        transient error doesn't strand the run as falsely-stale."""
        from app.services.scan_resume import beat
        interval = settings.SCAN_HEARTBEAT_INTERVAL_SECONDS
        while True:
            await asyncio.sleep(interval)
            try:
                async with self._sessions() as session:
                    await beat(session, run_id=run_id)
                    await session.commit()
            except SQLAlchemyError:
                logger.warning(
                    "scan heartbeat: failed to beat run %d (continuing)",
                    run_id,
                )

    async def _set_stage(
        self, resume: "ResumeState | None", stage: str,
    ) -> None:
        """Mark the run's current stage (FEAT-011). Best-effort: no resume
        row → skip; a DB error only logs — a progress marker must never
        abort the scan."""
        if resume is None:
            return
        from app.services.scan_resume import set_current_stage
        try:
            async with self._sessions() as session:
                await set_current_stage(
                    session, run_id=resume.run_id, stage=stage,
                )
                await session.commit()
        except SQLAlchemyError:
            logger.warning(
                "scan: failed to set current_stage=%s for run %s",
                stage, resume.run_id,
            )

    async def _scan_body(
        self, sc: ServiceChange, resume: "ResumeState | None",
    ) -> None:
        service_name = sc.service.name
        sha = sc.event.after_sha

        from app.services.scan_resume import (
            close_run, mark_engine_done, mark_phase_done, record_engine_run,
        )

        await self._set_stage(resume, "source_fetch")
        code_root = await self._source.fetch_service(sc)

        # ── Language detection + extractor dispatch (ADR-0015 §2) ──
        # Use manifest's declared language as tiebreaker; auto-detect for
        # everything else. Each registered extractor whose language is in
        # the detection result runs.
        await self._set_stage(resume, "extract_interfaces")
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

        await self._set_stage(resume, "upsert_interfaces")
        # Outbound call sites (Feign invocations + RestTemplate/WebClient).
        # Driven explicitly (not via the registry) because it needs the Feign
        # inventory just extracted. Best-effort: empty for non-Java roots.
        outbound_calls = OutboundCallExtractor().extract(code_root, feign_interfaces)
        # spring.application.name (off the event loop — fs walk) so cross-link
        # resolution can alias this service's logical id → its scan name.
        app_name = await asyncio.to_thread(detect_app_name, code_root)
        proj = sc.service.project or "default"
        async with self._sessions() as session:
            try:
                iface_report = await upsert_interfaces(
                    session,
                    service_name=service_name,
                    sha=sha,
                    interfaces=interfaces,
                    project=proj,
                )
                feign_report = await upsert_feign_interfaces(
                    session,
                    service_name=service_name,
                    sha=sha,
                    feign_interfaces=feign_interfaces,
                    project=proj,
                )
                outbound_report = await upsert_outbound_calls(
                    session,
                    service_name=service_name,
                    sha=sha,
                    calls=outbound_calls,
                    project=proj,
                )
                if app_name:
                    await session.execute(
                        update(ServiceRecordRow)
                        .where(
                            ServiceRecordRow.project == proj,
                            ServiceRecordRow.name == service_name,
                        )
                        .values(app_name=app_name)
                    )
                await session.commit()
            except Exception:
                await session.rollback()
                raise

        logger.info(
            "scan extract+write done — service=%s "
            "interfaces(ins=%d upd=%d del=%d) "
            "feign(ins=%d upd=%d del=%d methods=%d) outbound(n=%d)",
            service_name,
            iface_report.inserted, iface_report.updated, iface_report.deleted_stale,
            feign_report.interfaces_inserted, feign_report.interfaces_updated,
            feign_report.interfaces_deleted_stale, feign_report.methods_written,
            outbound_report.written,
        )

        # ── Pre-scan dependency analysis (task #166 layer 1) ────────────
        # Detect missing internal SNAPSHOT deps from another repo (the
        # tap-client problem). Operator sees a prominent warning naming
        # the absent jar; the scan proceeds with degraded coverage for
        # affected modules rather than silently failing.
        await self._set_stage(resume, "dependency_analysis")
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
            await self._set_stage(resume, "artifact_discovery")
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
        await self._set_stage(resume, "knowledge")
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
                        project=sc.service.project or "default",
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
        await self._set_stage(resume, "risk_classification")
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
                t0 = time.monotonic()
                async with self._sessions() as session:
                    risk_report = await self._risk_classifier.classify(
                        session,
                        service_name=service_name,
                        sha=sha,
                        code_root=code_root,
                        project=sc.service.project or "default",
                    )
                    await session.commit()
                risk_elapsed = time.monotonic() - t0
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
                        # Per-phase LLM cost (FEAT-009).
                        await record_engine_run(
                            session,
                            run_id=resume.run_id,
                            engine_name="risk_classify",
                            elapsed_seconds=risk_elapsed,
                            findings_count=risk_report.classified,
                            status="ok",
                            input_tokens=risk_report.input_tokens,
                            output_tokens=risk_report.output_tokens,
                            model=risk_report.model,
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
            await self._set_stage(resume, f"engine:{engine_name}")
            t0 = time.monotonic()
            result = await self._run_engine(
                engine, code_root, service_name, sha,
                tech_stack=_format_tech_stack(sc.service),
                run_id=resume.run_id if resume is not None else None,
                project=sc.service.project or "default",
            )
            elapsed = time.monotonic() - t0
            if resume is not None:
                try:
                    async with self._sessions() as session:
                        await mark_engine_done(
                            session,
                            run_id=resume.run_id,
                            engine_class_name=engine_name,
                        )
                        # Per-engine cost + timing (FEAT-009). result is None
                        # only if the engine raised (→ status=error).
                        await record_engine_run(
                            session,
                            run_id=resume.run_id,
                            engine_name=engine_name,
                            elapsed_seconds=elapsed,
                            findings_count=len(result.findings) if result else 0,
                            status=result.status if result else "error",
                            input_tokens=getattr(result, "input_tokens", None),
                            output_tokens=getattr(result, "output_tokens", None),
                            model=getattr(result, "model", None),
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
        await self._set_stage(resume, "corroboration")
        try:
            async with self._sessions() as session:
                report = await corroborate(
                    session, service_name=service_name,
                    project=sc.service.project or "default",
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
                t0 = time.monotonic()
                await self._set_stage(resume, "finding_review")
                report = await self._reviewer.review(
                    service_name=service_name,
                    code_root=code_root,
                    review_override=sc.review_findings,
                    project=sc.service.project or "default",
                )
                review_elapsed = time.monotonic() - t0
                if report.enabled:
                    logger.info(
                        "scan finding-review done — service=%s reviewed=%d "
                        "fp=%d closed=%d",
                        service_name, report.reviewed,
                        report.false_positive, report.closed,
                    )
                    if resume is not None:
                        try:
                            async with self._sessions() as session:
                                await record_engine_run(
                                    session,
                                    run_id=resume.run_id,
                                    engine_name="finding_review",
                                    elapsed_seconds=review_elapsed,
                                    findings_count=report.reviewed,
                                    status="ok",
                                    input_tokens=report.input_tokens,
                                    output_tokens=report.output_tokens,
                                    model=report.model,
                                )
                                await session.commit()
                        except SQLAlchemyError:
                            logger.exception(
                                "scan: failed to record finding_review cost "
                                "for service=%s", service_name,
                            )
            except Exception:
                logger.exception(
                    "finding review failed for service=%s "
                    "(continuing — findings already written)",
                    service_name,
                )

        # ── Cross-service links (跨服务调用拓扑) ─────────────────────────
        # Recompute the whole project's outbound→interface edges now that this
        # service's interfaces + outbound calls are persisted. Project-wide so
        # an edge A→B lights up regardless of which end was scanned first.
        # Soft-failure: a topology error must never abort the scan. Runs even
        # when the system profile is disabled — the edges are useful on their
        # own (project rollup reads them).
        try:
            await self._set_stage(resume, "cross_service_links")
            project = sc.service.project or "default"
            async with self._sessions() as session:
                link_report = await compute_cross_links(session, project=project)
                await session.commit()
            logger.info(
                "scan cross-links done — project=%s outbound=%d linked=%d",
                project, link_report.outbound_total, link_report.linked,
            )
        except Exception:
            logger.exception(
                "scan: cross-service link computation failed for service=%s "
                "(continuing — outbound/interfaces already written)",
                service_name,
            )

        # ── System profile (系统画像 / FEAT) ────────────────────────────
        # Synthesize a per-service system-level view LAST, so it references
        # the final interfaces (暴露面) + findings (风险点) rather than
        # recomputing them. Deterministic framework/flow extraction + one AI
        # narrative call. Soft-failure like corroboration/review — a profile
        # error must never abort the scan. Resume: skip when a current-version
        # profile row for this sha already exists (the row is its own marker).
        if settings.SYSTEM_PROFILE_ENABLED:
            try:
                await self._set_stage(resume, "system_profile")
                project = sc.service.project or "default"
                declared_lang = (
                    sc.service.language
                    if isinstance(sc.service.language, str) else None
                )
                from app.services.profiling import (
                    PROFILE_VERSION,
                    has_current_profile,
                    upsert_system_profile,
                )
                async with self._sessions() as session:
                    up_to_date = await has_current_profile(
                        session, service_name=service_name, sha=sha,
                        project=project, generator_version=PROFILE_VERSION,
                    )
                if up_to_date:
                    logger.info(
                        "scan: system profile up-to-date — service=%s sha=%s",
                        service_name, sha[:8],
                    )
                else:
                    t0 = time.monotonic()
                    # build (reads) + upsert (write) share ONE transaction so a
                    # crash between them can't leave a half-written profile
                    # (FIX-011: 落库与标完成同一事务).
                    async with self._sessions() as session:
                        profile_result = await self._profile_builder.build(
                            session,
                            service_name=service_name,
                            sha=sha,
                            project=project,
                            code_root=code_root,
                            declared_language=declared_lang,
                            declared_framework=sc.service.framework,
                        )
                        await upsert_system_profile(
                            session, service_name=service_name, sha=sha,
                            project=project, result=profile_result,
                        )
                        await session.commit()
                    profile_elapsed = time.monotonic() - t0
                    logger.info(
                        "scan system profile done — service=%s framework=%s "
                        "endpoints=%s",
                        service_name,
                        profile_result.framework.get("framework"),
                        profile_result.surface.get("total_endpoints"),
                    )
                    if resume is not None:
                        async with self._sessions() as session:
                            # Pseudo-engine cost row (FEAT-009), same as
                            # risk_classify / finding_review — not in the
                            # engine catalog.
                            await record_engine_run(
                                session,
                                run_id=resume.run_id,
                                engine_name="system_profile",
                                elapsed_seconds=profile_elapsed,
                                findings_count=0,
                                status="ok",
                                input_tokens=profile_result.input_tokens,
                                output_tokens=profile_result.output_tokens,
                                model=profile_result.model,
                            )
                            await session.commit()
            except (OSError, SQLAlchemyError):
                logger.exception(
                    "system profile failed for service=%s "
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
        run_id: int | None = None,
        project: str = "default",
    ) -> "ScanResult | None":
        """Run one engine + attribute its findings + upsert to DB.

        `run_id` 是本次扫描的 scan_run id,upsert 时落到每条 finding 的
        `last_seen_scan_run_id`,支撑控制台「最近 N 次扫描」过滤。离线/无 run
        场景传 None(writer 保留旧值)。`project` 是多项目隔离维度(FEAT-025),
        stamp 到每条 finding 并折进 dedup_key。

        Engines never raise (they return a ScanResult with a status
        field) — so this method's own try/except only catches DB issues
        during the attribution + upsert step.

        Returns the engine's ScanResult (for per-engine cost/timing
        recording by the caller), or None if the engine raised.
        """
        engine_name = type(engine).__name__
        try:
            result = await engine.scan(
                code_root, service_name=service_name, sha=sha,
                tech_stack=tech_stack, run_id=run_id, project=project,
            )
        except Exception:
            logger.exception(
                "scan engine %s raised unexpectedly for service=%s "
                "(continuing — other engines + downstream proceed)",
                engine_name, service_name,
            )
            return None

        if result.status != "ok":
            logger.warning(
                "scan engine %s returned status=%s message=%s (skipping its findings)",
                engine_name, result.status, result.message,
            )
            return result

        if not result.findings:
            logger.info(
                "scan engine %s produced 0 findings for service=%s",
                engine_name, service_name,
            )
            return result

        if result.persisted:
            # Engine already wrote findings + scan verdicts + interface
            # attribution + scan_run_id itself (AIEngine per-plan checkpoint).
            # Skip the re-persist below to avoid a double write; the caller
            # still records the engine's cost/count from len(result.findings).
            logger.info(
                "scan engine %s self-persisted %d findings (checkpoint) — "
                "skipping re-persist for service=%s",
                engine_name, len(result.findings), service_name,
            )
            return result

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
                    f.project = project   # multi-project scoping (FEAT-025)
                    if f.interface_id is not None:
                        # Engine-supplied attribution (typically AI per-interface)
                        iface_id = f.interface_id
                        via = "direct_handler"
                    else:
                        # Tool engine — derive via L2 containment
                        iface_id = attribute(f, index)
                        via = "direct_handler"   # L2 implies finding is in handler body

                    outcome = await upsert_finding(
                        session, finding=f, sha=sha, scan_run_id=run_id,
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
        return result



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

