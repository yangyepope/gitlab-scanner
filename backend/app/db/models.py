"""ORM models for the scanner database.

Tables:
  service_interfaces       — endpoint inventory (Phase 2 step 1)
  service_outbound_calls   — outbound HTTP/RPC calls each service makes
  cross_service_links      — derived: outbound_call → target interface
  service_knowledge_docs   — dev-authored CLAUDE.md / docs/ai/*.md per service+sha

See docs/adr/0006-cross-service-tracking-via-manifest.md,
docs/adr/0010-database-and-schema.md, and
docs/adr/0011-business-knowledge-via-claude-md.md for design rationale.

Naming convention: classes end with `Row` (e.g. ServiceInterfaceRow) so
they never collide with the Pydantic models in app.models (e.g. Service).
"""
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    ForeignKey,
    Index,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base


class ServiceInterfaceRow(Base):
    """One row per (service, http_method, path) — a single API endpoint."""

    __tablename__ = "service_interfaces"
    __table_args__ = (
        UniqueConstraint("project", "service_name", "http_method", "path", name="uq_interface"),
        Index("ix_interfaces_service", "service_name"),
        Index("ix_interfaces_risk", "risk_level"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # Identity — service.name from manifest YAML (no FK; manifest may live elsewhere)
    service_name: Mapped[str] = mapped_column(index=True)
    # Multi-project scoping (FEAT-025 / ADR-0019).
    project: Mapped[str] = mapped_column(default="default", index=True)

    # The endpoint itself
    http_method: Mapped[str] = mapped_column()           # GET/POST/PUT/DELETE/PATCH
    path: Mapped[str] = mapped_column()                  # /api/users/{id}
    handler: Mapped[str | None] = mapped_column(default=None)  # FQN: com.x.UserController.get

    # Where the endpoint is defined in source
    file_path: Mapped[str | None] = mapped_column(default=None)
    line_number: Mapped[int | None] = mapped_column(default=None)

    # Raw business description from source (Javadoc / @Operation summary).
    # Kept separate from `business_summary` so AI enrichment doesn't clobber
    # what the developer wrote.
    description: Mapped[str | None] = mapped_column(default=None)

    # Provenance
    source: Mapped[str] = mapped_column(default="code")        # openapi | code | both
    source_doc_path: Mapped[str | None] = mapped_column(default=None)
    # How this interface was discovered: "regex" (deterministic extractor)
    # or "llm" (gap-fill pass caught a route the regex missed). Lets the UI
    # flag lower-confidence LLM-derived endpoints.
    extraction_source: Mapped[str] = mapped_column(default="regex")

    # Business profile (filled later by AI learning step)
    business_summary: Mapped[str | None] = mapped_column(default=None)
    sensitivity: Mapped[str | None] = mapped_column(default=None)   # public/user-data/financial/admin
    op_type: Mapped[str | None] = mapped_column(default=None)        # read/write/delete/admin
    risk_level: Mapped[str | None] = mapped_column(default=None)     # P0/P1/P2
    # Operator edited the business profile via the admin API (FEAT-022) →
    # the AI risk-classify phase skips this interface so it won't clobber
    # the human judgement (parity with knowledge-doc `human_edited`).
    human_locked: Mapped[bool] = mapped_column(Boolean, default=False)

    # Lineage
    extracted_at: Mapped[datetime] = mapped_column()
    source_sha: Mapped[str | None] = mapped_column(default=None)


class ServiceOutboundCallRow(Base):
    """One row per outbound HTTP/RPC call site in a service's code."""

    __tablename__ = "service_outbound_calls"
    __table_args__ = (
        Index("ix_outbound_service", "service_name"),
        Index("ix_outbound_target_host", "target_host"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # The service making the call
    service_name: Mapped[str] = mapped_column(index=True)
    # Multi-project scoping (FEAT-025 / ADR-0019).
    project: Mapped[str] = mapped_column(default="default", index=True)

    # Source code location
    file_path: Mapped[str | None] = mapped_column(default=None)
    line_number: Mapped[int | None] = mapped_column(default=None)
    caller_method: Mapped[str | None] = mapped_column(default=None)

    # The call itself
    raw_url: Mapped[str | None] = mapped_column(default=None)       # original string, may contain ${var}
    target_host: Mapped[str | None] = mapped_column(default=None)   # parsed host (authz-svc, ...)
    target_path: Mapped[str | None] = mapped_column(default=None)
    http_method: Mapped[str | None] = mapped_column(default=None)

    # Resolution quality
    resolution: Mapped[str] = mapped_column(default="literal")     # literal | variable | unresolved
    confidence: Mapped[str] = mapped_column(default="medium")      # high | medium | low

    extracted_at: Mapped[datetime] = mapped_column()
    source_sha: Mapped[str | None] = mapped_column(default=None)


class CrossServiceLinkRow(Base):
    """Derived link: one outbound_call → one target interface.

    Computed by matching outbound_call.(target_host, target_path) against
    service_interfaces. Unmatched outbound calls don't appear here.
    """

    __tablename__ = "cross_service_links"
    __table_args__ = (
        UniqueConstraint("outbound_call_id", name="uq_link_outbound"),
        Index("ix_link_target_interface", "target_interface_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    outbound_call_id: Mapped[int] = mapped_column(
        ForeignKey("service_outbound_calls.id", ondelete="CASCADE"),
    )
    target_interface_id: Mapped[int] = mapped_column(
        ForeignKey("service_interfaces.id", ondelete="CASCADE"),
    )
    confidence: Mapped[str] = mapped_column(default="medium")    # high | medium | low

    computed_at: Mapped[datetime] = mapped_column()


class ServiceKnowledgeDocRow(Base):
    """Dev-authored business-context markdown for a service at a given SHA.

    Captured during scan worker's md discovery step. One row per
    (service, sha, doc_path) — same doc at different SHAs is multiple rows
    so historical SHAs can be re-scanned exactly. Cleanup happens at
    service / SHA retirement time, not on per-pull basis.

    See ADR-0011 for the discovery convention and AI fallback.
    """

    __tablename__ = "service_knowledge_docs"
    __table_args__ = (
        UniqueConstraint(
            "project", "service_name", "sha", "doc_path", name="uq_knowledge_doc"
        ),
        Index("ix_knowledge_service_sha", "service_name", "sha"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    service_name: Mapped[str] = mapped_column()
    # Multi-project scoping (FEAT-025 / ADR-0019). Denormalized project key
    # so every service-domain row is isolated + filterable per project.
    project: Mapped[str] = mapped_column(default="default", index=True)
    sha: Mapped[str] = mapped_column()                   # commit SHA of the source pull
    doc_path: Mapped[str] = mapped_column()              # relative to service root
    content: Mapped[str] = mapped_column()               # raw markdown
    content_hash: Mapped[str] = mapped_column()          # SHA-256 of content, for cache hit

    # How was this doc selected for ingestion?
    source: Mapped[str] = mapped_column()                # "convention" | "ai_detected" | "manual"
    classification_reason: Mapped[str | None] = mapped_column(default=None)
    classifier_prompt_version: Mapped[str | None] = mapped_column(default=None)
    # What KIND of knowledge this is (FEAT-018). Persisted so the console can
    # show/filter it. Only `ai_context` docs are fed to the AI scan context
    # (see knowledge/context.py); `user_doc`/`ops_doc` are stored for
    # visibility but NOT fed. Convention docs (CLAUDE.md/docs/ai) are tagged
    # `ai_context`. NULL = legacy row (pre-FEAT-018) → treated as ai_context.
    classification: Mapped[str | None] = mapped_column(default=None)
    # True once an operator edits this doc via the admin API — re-ingestion
    # then leaves it alone (manual edit wins), mirroring how the interface
    # `description` (dev-authored) is kept apart from AI-filled fields.
    human_edited: Mapped[bool] = mapped_column(Boolean, default=False)

    created_at: Mapped[datetime] = mapped_column()


class ServiceFeignInterfaceRow(Base):
    """One @FeignClient interface declared in a service's *-client module.

    Represents an outbound API CONTRACT — "service A publishes this Feign
    interface so others (B, C, …) can call into A". The declaring service
    is recorded in `service_name`; the *target* of the contract is in
    `target_service` (the `value` / `name` attribute of @FeignClient).

    Call sites (which services / methods actually use the interface) come
    later as Step 4B; that's tracked separately in `service_outbound_calls`.
    """

    __tablename__ = "service_feign_interfaces"
    __table_args__ = (
        UniqueConstraint(
            "project", "service_name", "interface_fqn", name="uq_feign_iface"
        ),
        Index("ix_feign_iface_service", "service_name"),
        Index("ix_feign_iface_target", "target_service"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # The service that declares this Feign client (lives in service's *-client module)
    service_name: Mapped[str] = mapped_column()
    # Multi-project scoping (FEAT-025 / ADR-0019). Denormalized project key
    # so every service-domain row is isolated + filterable per project.
    project: Mapped[str] = mapped_column(default="default", index=True)

    # Identity
    interface_fqn: Mapped[str] = mapped_column()    # com.x.tap.client.TenantClient
    target_service: Mapped[str | None] = mapped_column(default=None)  # "tap"
    base_url: Mapped[str | None] = mapped_column(default=None)  # raw url= as written
    resolution: Mapped[str] = mapped_column(default="unresolved")   # literal | variable | unresolved

    # Interface-level business description (class Javadoc)
    description: Mapped[str | None] = mapped_column(default=None)

    # Source location
    file_path: Mapped[str | None] = mapped_column(default=None)
    line_number: Mapped[int | None] = mapped_column(default=None)

    extracted_at: Mapped[datetime] = mapped_column()
    source_sha: Mapped[str | None] = mapped_column(default=None)


class ServiceFeignMethodRow(Base):
    """One method of a @FeignClient interface — one outbound RPC contract."""

    __tablename__ = "service_feign_methods"
    __table_args__ = (
        UniqueConstraint(
            "interface_id", "http_method", "path", "handler_method",
            name="uq_feign_method",
        ),
        Index("ix_feign_method_interface", "interface_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    interface_id: Mapped[int] = mapped_column(
        ForeignKey("service_feign_interfaces.id", ondelete="CASCADE"),
    )

    http_method: Mapped[str] = mapped_column()
    path: Mapped[str] = mapped_column()             # already merged with class prefix
    handler_method: Mapped[str] = mapped_column()
    line_number: Mapped[int | None] = mapped_column(default=None)

    # Method-level Javadoc / @Operation summary
    description: Mapped[str | None] = mapped_column(default=None)


class FindingRow(Base):
    """One row per (engine, finding) — see ADR-0013.

    Different engines reporting the same logical vulnerability live as
    different rows; they may later be linked via `finding_group_id`.

    AI judgments DO NOT live on this row — they're in `finding_verdicts`
    with a 1:N history. The pair (`status`, `closed_reason`) tracks the
    workflow lifecycle, orthogonal to whether AI thinks it's real.
    """

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("dedup_key", name="uq_findings_dedup_key"),
        Index("ix_findings_service", "service_name"),
        Index("ix_findings_status", "status"),
        Index("ix_findings_group", "finding_group_id"),
        Index("ix_findings_interface", "interface_id"),
        # NB: partial index `WHERE status='open'` would be the perfect cover
        # but SQLite (used by tests) syntax for partial indexes is awkward
        # and Alembic autogen doesn't always replicate it cleanly. The plain
        # composite index below is good enough for our query volume.
        Index("ix_findings_severity_open", "service_name", "severity", "status"),
        # 支撑「最近 N 次扫描」过滤:list_findings 按 last_seen_scan_run_id IN (...) 筛
        Index("ix_findings_last_run", "last_seen_scan_run_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # Identity (ADR-0013 Q2 — synthetic, Python-computed)
    dedup_key: Mapped[str] = mapped_column()

    # What service this finding belongs to
    service_name: Mapped[str] = mapped_column()
    # Multi-project scoping (FEAT-025 / ADR-0019). Denormalized project key
    # so every service-domain row is isolated + filterable per project.
    project: Mapped[str] = mapped_column(default="default", index=True)

    # Engine-produced fields (ADR-0013 Q1)
    engine: Mapped[str] = mapped_column()        # "semgrep" | "codeql" | "trivy" | "ai_agentskills" | ...
    rule_id: Mapped[str] = mapped_column()       # engine-specific rule ID
    severity: Mapped[str] = mapped_column()      # LOW | MEDIUM | HIGH | CRITICAL
    file_path: Mapped[str | None] = mapped_column(default=None)
    line_number: Mapped[int | None] = mapped_column(default=None)
    message: Mapped[str | None] = mapped_column(default=None)
    cwe_id: Mapped[str | None] = mapped_column(default=None)        # "CWE-89"
    cve_id: Mapped[str | None] = mapped_column(default=None)        # only CVE engines fill this
    raw_output: Mapped[dict | list | None] = mapped_column(JSON, default=None)

    # Cross-engine clustering — populated by the corroboration worker
    # (ADR-0016). NULL means "not joined yet" or "this finding is the
    # only one in its group" (LOW confidence). SET NULL on delete so
    # re-runs can wipe + recompute groups without cascading findings.
    finding_group_id: Mapped[int | None] = mapped_column(
        ForeignKey("finding_groups.id", ondelete="SET NULL"),
        default=None,
    )

    # Interface attribution (per ADR-0005 + L2 containment heuristic).
    # NULL = the finding lives in code not contained in any single handler
    # (shared util / service / repo). FK SET NULL so a renamed/removed
    # interface doesn't cascade-delete its historical findings.
    interface_id: Mapped[int | None] = mapped_column(
        ForeignKey("service_interfaces.id", ondelete="SET NULL"),
        default=None,
    )

    # Detection window (ADR-0013 Q2)
    first_seen_at: Mapped[datetime] = mapped_column()
    last_seen_at: Mapped[datetime] = mapped_column()
    first_seen_sha: Mapped[str | None] = mapped_column(default=None)
    last_seen_sha: Mapped[str | None] = mapped_column(default=None)
    # 最后一次「看到」这条 finding 的 scan_run。为什么存精确 run id 而不是靠
    # last_seen_sha 反推:同一 commit 可能被重复触发扫描(多个 run 共享同一
    # sha),按 sha 匹配会把「本次没扫到」的旧 finding 误算进最近扫描。存精确
    # run id 让「最近 N 次扫描包含哪些 finding」可精确回答(见控制台服务详情页
    # Findings 标签的 recent_runs 过滤)。FK SET NULL:删 scan_run 不级联删
    # finding 的历史。写入见 writer.upsert_finding(两条路径都刷新)。
    last_seen_scan_run_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="SET NULL"),
        default=None,
    )

    # Lifecycle (ADR-0013 Q4)
    status: Mapped[str] = mapped_column(default="open")             # "open" | "closed"
    closed_reason: Mapped[str | None] = mapped_column(default=None)  # see ADR-0013 §4
    closed_at: Mapped[datetime | None] = mapped_column(default=None)
    closed_by: Mapped[str | None] = mapped_column(default=None)
    closed_note: Mapped[str | None] = mapped_column(default=None)

    # External integration (ADR-0013 §6)
    external_issue_url: Mapped[str | None] = mapped_column(default=None)


class FindingVerdictRow(Base):
    """One AI / human judgment on a finding — see ADR-0013 Q3.

    Append-only history. `is_current=true` on at most one row per finding
    (enforced in writer code, since SQLite/Postgres partial unique index
    portability is awkward).

    The `layer` field distinguishes:
      - "scan": initial verdict produced when an AI engine generated the
                finding (e.g. AI + AgentSkills as a scan engine)
      - "post_process": post-processing AI's judgment of a finding from
                any engine
      - "human": manual override by a reviewer
    """

    __tablename__ = "finding_verdicts"
    __table_args__ = (
        Index("ix_verdict_finding", "finding_id"),
        Index("ix_verdict_current_finding", "finding_id", "is_current"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"),
    )

    verdict: Mapped[str] = mapped_column()           # "true_positive" | "false_positive" | "needs_review"
    confidence: Mapped[str] = mapped_column()        # "high" | "medium" | "low"
    reasoning: Mapped[str | None] = mapped_column(default=None)
    fix_suggestion: Mapped[str | None] = mapped_column(default=None)

    # Provenance
    layer: Mapped[str] = mapped_column()             # "scan" | "post_process" | "human"
    model: Mapped[str | None] = mapped_column(default=None)
    prompt_version: Mapped[str | None] = mapped_column(default=None)

    is_current: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column()


class FindingGroupRow(Base):
    """Cross-engine corroboration group — ADR-0016.

    One row per cluster of findings the corroboration worker decided
    are the same logical vulnerability (matched by file_path + line ± 5
    + cwe_id). Each row carries:

      - `signature`     — deterministic identity ("<file>:<line//5>:<cwe>")
      - `member_count`  — how many findings landed in this group
      - `cross_type`    — True iff ≥1 AI engine AND ≥1 tool engine reported
      - `confidence`    — HIGH | MEDIUM | LOW per ADR-0016 §4
      - `evidence`      — JSON {"engines":[...], "rule_ids":[...]}

    Groups are wiped + recomputed each scan; downstream consumers that
    need cross-scan stability should join on `signature`, not `id`.
    """

    __tablename__ = "finding_groups"
    __table_args__ = (
        Index("ix_finding_groups_service", "service_name"),
        Index("ix_finding_groups_signature", "service_name", "signature"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    service_name: Mapped[str] = mapped_column()
    # Multi-project scoping (FEAT-025 / ADR-0019). Denormalized project key
    # so every service-domain row is isolated + filterable per project.
    project: Mapped[str] = mapped_column(default="default", index=True)
    signature: Mapped[str] = mapped_column()
    member_count: Mapped[int] = mapped_column()
    cross_type: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    confidence: Mapped[str] = mapped_column()   # HIGH | MEDIUM | LOW
    evidence: Mapped[dict | list | None] = mapped_column(JSON, default=None)

    created_at: Mapped[datetime] = mapped_column()
    updated_at: Mapped[datetime] = mapped_column()


class FindingInterfaceLinkRow(Base):
    """N:M link between a finding and the interfaces it affects.

    Why this exists (ADR-0015 §12): per-interface AI scanning naturally
    produces "same finding affects multiple interfaces" — e.g. a bug in
    `StringUtil.escape()` is in the call chain of 10 different controllers.
    The `findings.interface_id` 1:1 column keeps the "first seen on" link
    for fast lookup; this table records the full N:M attribution.

    `via` field records HOW each interface reaches the finding:
      - "direct_handler"      — finding line is INSIDE the handler method body
      - "transitive_call"     — finding is in code transitively called from the
                                handler (CodeQL call graph)
      - "cross_service_feign" — finding is in code reached via Feign cross-service
                                call (join with service_feign_interfaces)
    """

    __tablename__ = "finding_interface_links"
    __table_args__ = (
        UniqueConstraint(
            "finding_id", "interface_id", name="uq_finding_iface_link"
        ),
        Index("ix_link_finding", "finding_id"),
        Index("ix_link_interface", "interface_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"),
    )
    interface_id: Mapped[int] = mapped_column(
        ForeignKey("service_interfaces.id", ondelete="CASCADE"),
    )

    via: Mapped[str] = mapped_column()   # see class docstring for enum values

    created_at: Mapped[datetime] = mapped_column()


class FindingScanRunRow(Base):
    """N:M 观测记录:一条 finding 在某次 scan_run 里被「看到」过。

    为什么需要它(而非只靠 findings.first_seen/last_seen_scan_run_id):
    去重后每条 finding 只保留首次/最后一次被观测的 run,无法回答「第 N 次扫描
    到底产出了哪些 finding」。AI 引擎非确定性,每次扫描重新命中的子集都不同;
    控制台服务详情页要「按扫描次数看该次真实产出」就必须有完整的 finding↔run
    观测关系。每次 upsert_finding(无论新插入还是刷新既有行)都在此登记一行。

    唯一约束 (finding_id, scan_run_id):同一 finding 在同一次扫描里只记一次
    (即便多引擎命中同一指纹)。删 finding 或删 scan_run 均级联清理观测行。

    历史局限:本表上线前的存量 finding 只能从 last_seen_scan_run_id 回填一行,
    真正「每次扫描产出全集」要等各服务重扫后才逐步精确(见建表迁移说明)。
    """

    __tablename__ = "finding_scan_runs"
    __table_args__ = (
        UniqueConstraint(
            "finding_id", "scan_run_id", name="uq_finding_scan_run"
        ),
        Index("ix_finding_scan_run_run", "scan_run_id"),
        Index("ix_finding_scan_run_finding", "finding_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"),
    )
    scan_run_id: Mapped[int] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="CASCADE"),
    )

    observed_at: Mapped[datetime] = mapped_column()


class ScanRunRow(Base):
    """One row per (service, sha, started_at) — scan-level checkpoint.

    Lets a crashed/interrupted scan resume: next scan of the same
    (service, sha) loads the previous run's `engines_completed`
    + `phases_completed` and skips those steps.

    Lifecycle:
      - `status='running'` on entry, stays running while phases tick off
      - `status='completed'` when __call__ returns cleanly
      - `status='timed_out'` when the stale-run sweeper finds a running row
        whose `last_heartbeat` (or `started_at` fallback) is older than
        SCAN_HEARTBEAT_TIMEOUT_SECONDS — a scan whose process died without
        closing the row. A per-scan heartbeat task refreshes `last_heartbeat`
        every SCAN_HEARTBEAT_INTERVAL_SECONDS so long-but-alive scans aren't
        swept. See scan_resume.beat / sweep_stale_runs.
      - `status='aborted'` when a fresh /admin/scan trigger supersedes a
        prior running row for the same service.

    AIEngine has finer-grained checkpointing via `ai_plan_runs` —
    `engines_completed` only flips to 'AIEngine' once ALL plans
    for that engine are done.
    """

    __tablename__ = "scan_runs"
    __table_args__ = (
        UniqueConstraint(
            "service_name", "sha", "started_at",
            name="uq_scan_run_svc_sha_start",
        ),
        Index("ix_scan_run_resume", "service_name", "sha", "status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    service_name: Mapped[str] = mapped_column()
    # Multi-project scoping (FEAT-025 / ADR-0019). Denormalized project key
    # so every service-domain row is isolated + filterable per project.
    project: Mapped[str] = mapped_column(default="default", index=True)
    sha: Mapped[str] = mapped_column()
    started_at: Mapped[datetime] = mapped_column()
    finished_at: Mapped[datetime | None] = mapped_column(default=None)
    status: Mapped[str] = mapped_column(default="running")
    # Liveness marker: a per-scan heartbeat task bumps this while the scan
    # runs. The stale-run sweeper marks running rows whose heartbeat (or
    # started_at, if never beaten) is older than the timeout as 'timed_out'.
    last_heartbeat: Mapped[datetime | None] = mapped_column(default=None)
    # Human-facing marker of the stage currently executing (FEAT-011):
    # 'source_fetch' / 'extract_interfaces' / 'engine:CodeQLEngine' / ...
    # Set at each stage boundary; cleared to None on clean close. On
    # timeout/abort it retains the last stage (shows where the scan died).
    current_stage: Mapped[str | None] = mapped_column(default=None)
    # When the current stage began (set alongside current_stage). Lets the
    # console show how long the in-flight stage/engine has been running — the
    # per-engine `elapsed_seconds` is only recorded once an engine *finishes*,
    # so without this a long-running engine (e.g. ai_sonnet on a big monorepo)
    # shows no timer at all. Cleared to None on clean close.
    current_stage_started_at: Mapped[datetime | None] = mapped_column(default=None)
    # List of engine class names that finished cleanly ('SemgrepEngine', ...)
    engines_completed: Mapped[list] = mapped_column(JSON, default=list)
    # Free-form phase markers — knowledge_done, dep_analysis_done, etc.
    phases_completed: Mapped[dict] = mapped_column(JSON, default=dict)
    # Number of times this row has been resumed (debug aid).
    resume_count: Mapped[int] = mapped_column(default=0)

    # ── 触发来源(FEAT:扫描任务触发来源记录)────────────────────────────
    # 记录「这次扫描是谁、以何种方式发起的」。仅在开新行(fresh)时写入,
    # resume 分支不覆盖——首次是什么触发的就一直是什么,重扫不改写来源。
    # 全部可空:存量行 + 极端降级路径(open_or_resume_run 未拿到 event)为 NULL。
    #   trigger_type: 'push' / 'merge_request' = webhook 自动;'manual' = 控制台手动
    trigger_type: Mapped[str | None] = mapped_column(default=None)
    # 触发人 GitLab 用户名;手动扫描为 'admin'(admin 合成事件的 actor)
    trigger_actor: Mapped[str | None] = mapped_column(default=None)
    # 触发分支 / ref
    trigger_ref: Mapped[str | None] = mapped_column(default=None)
    # MR iid;push / manual 无 MR 时为 NULL
    trigger_mr_iid: Mapped[int | None] = mapped_column(default=None)
    # 事件发生时刻(webhook 收到 / 手动点击),区别于 started_at 扫描实际开始时刻
    triggered_at: Mapped[datetime | None] = mapped_column(default=None)


class AIPlanRunRow(Base):
    """One row per AI plan (interface × category × prompt_version × engine).

    Existence = 'this plan was already attempted in a prior run for the
    same (service, sha)'. AIEngine reads this set at scan start and
    filters its plan list to skip already-done work.

    Findings themselves live in `findings` (keyed by dedup_key);
    this table is just the per-plan resume marker.
    """

    __tablename__ = "ai_plan_runs"
    __table_args__ = (
        UniqueConstraint(
            "service_name", "sha", "engine_name", "interface_id",
            "category_name", "prompt_version",
            name="uq_ai_plan_run_unique",
        ),
        Index("ix_ai_plan_resume", "service_name", "sha", "engine_name"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    service_name: Mapped[str] = mapped_column()
    # Multi-project scoping (FEAT-025 / ADR-0019). Denormalized project key
    # so every service-domain row is isolated + filterable per project.
    project: Mapped[str] = mapped_column(default="default", index=True)
    sha: Mapped[str] = mapped_column()
    # 'ai_sonnet' / 'ai_opus' — two AIEngine instances cover the same
    # (interface, category) tuples independently.
    engine_name: Mapped[str] = mapped_column()
    interface_id: Mapped[int] = mapped_column()
    category_name: Mapped[str] = mapped_column()
    prompt_version: Mapped[str] = mapped_column()
    finished_at: Mapped[datetime] = mapped_column()
    findings_count: Mapped[int] = mapped_column(default=0)
    # 'completed' | 'failed' (LLM call failed) — failed plans are
    # still recorded so resume doesn't re-attempt them forever, but
    # operator can choose to clear them and retry.
    outcome: Mapped[str] = mapped_column(default="completed")


class InterfaceRiskRunRow(Base):
    """One row per interface risk-classification attempt.

    Existence = 'this interface was already risk-classified in a prior run
    for the same (service, sha, prompt_version)'. The risk phase reads this
    set at start and skips already-done interfaces, so a crashed/resumed
    scan doesn't re-pay LLM cost. Mirrors AIPlanRunRow's resume pattern but
    at per-interface granularity (risk classification is one call per
    interface, not interface × category).

    The classification result itself lands on ServiceInterfaceRow's
    risk_level/sensitivity/op_type/business_summary columns; this table is
    just the resume marker.
    """

    __tablename__ = "interface_risk_runs"
    __table_args__ = (
        UniqueConstraint(
            "service_name", "sha", "interface_id", "prompt_version",
            name="uq_interface_risk_run_unique",
        ),
        Index("ix_interface_risk_resume", "service_name", "sha"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    service_name: Mapped[str] = mapped_column()
    # Multi-project scoping (FEAT-025 / ADR-0019). Denormalized project key
    # so every service-domain row is isolated + filterable per project.
    project: Mapped[str] = mapped_column(default="default", index=True)
    sha: Mapped[str] = mapped_column()
    interface_id: Mapped[int] = mapped_column()
    prompt_version: Mapped[str] = mapped_column()
    finished_at: Mapped[datetime] = mapped_column()
    # 'completed' | 'failed' (LLM call failed but recorded so resume doesn't
    # retry forever) | 'prefilter' (rule-based, no LLM call).
    outcome: Mapped[str] = mapped_column(default="completed")


class AppConfigRow(Base):
    """Runtime configuration override — one row per overridden Settings field.

    Sparse: only fields the operator changed via the admin console live here.
    A field absent from this table falls back to its env/.env value (or the
    Settings default). `key` matches a `Settings` field name exactly; `value`
    is stored as JSON so list/bool/int fields round-trip losslessly.

    On startup and after each write, `config_store.apply_to_settings` pushes
    these onto the process-wide `settings` singleton (validated via the
    field's pydantic type) so the scanner reads them without a restart.
    """

    __tablename__ = "app_config"

    key: Mapped[str] = mapped_column(primary_key=True)
    value: Mapped[dict | list | str | int | float | bool | None] = mapped_column(
        JSON, default=None,
    )
    updated_at: Mapped[datetime] = mapped_column()
    updated_by: Mapped[str | None] = mapped_column(default=None)


class ScanEngineRunRow(Base):
    """One row per (scan_run, engine) — per-engine cost + timing.

    Records wall-clock elapsed and (for LLM-backed engines) token usage so
    the admin console can show cost/throughput per engine. `engine_name`
    matches the value used in `scan_runs.engines_completed` (e.g. 'semgrep',
    'ai_sonnet', 'ai_opus') plus the two post-engine LLM phases
    ('finding_review', 'risk_classify').

    Written best-effort after each engine/phase completes; a missing row
    just means that engine wasn't reached (or the scan ran without a
    scan_runs checkpoint). Token columns are NULL for non-LLM engines.
    """

    __tablename__ = "scan_engine_runs"
    __table_args__ = (
        UniqueConstraint(
            "scan_run_id", "engine_name", name="uq_scan_engine_run_unique",
        ),
        Index("ix_scan_engine_run_scan", "scan_run_id"),
        Index("ix_scan_engine_run_engine", "engine_name"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_run_id: Mapped[int] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="CASCADE"),
    )
    engine_name: Mapped[str] = mapped_column()
    elapsed_seconds: Mapped[float] = mapped_column()
    findings_count: Mapped[int] = mapped_column(default=0)
    input_tokens: Mapped[int | None] = mapped_column(default=None)
    output_tokens: Mapped[int | None] = mapped_column(default=None)
    model: Mapped[str | None] = mapped_column(default=None)
    status: Mapped[str] = mapped_column(default="ok")   # ok | skipped | error
    finished_at: Mapped[datetime] = mapped_column()


class DastRunRow(Base):
    """One DAST (active/dynamic) scan of a service's running target (FEAT-035).

    Deliberately a SEPARATE table from `scan_runs`, not a `scan_kind` flag on
    it. DAST has a different lifecycle: target-driven (no source sha), no
    extract/knowledge/SAST-engine phase pipeline. Reusing scan_runs would force
    the SAST progress derivation (build_stage_statuses, FIX-010) to render bogus
    SAST stages for a DAST row. Keeping the state machines separate keeps each
    single-authority (FIX-010) and clean.

    DAST findings persist to `findings` via upsert_finding with
    scan_run_id=None, so they dedup/appear in the findings list (engine=
    'nuclei') but don't join the SAST-oriented finding_scan_runs observation
    table. This row is the DAST scan's own record: target, status, per-engine
    results (name/status/findings/elapsed as JSON), and the authorization
    outcome (skip_reason) so a refused attempt is a distinguishable audit row
    rather than a silent no-op (FIX-007).
    """

    __tablename__ = "dast_runs"
    __table_args__ = (
        Index("ix_dast_run_service", "project", "service_name"),
        Index("ix_dast_run_status", "status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    project: Mapped[str] = mapped_column(default="default", index=True)
    service_name: Mapped[str] = mapped_column()
    # The authorized target the engines hit. NULL when the run was refused
    # before a target could be resolved (skip_reason explains why).
    target_url: Mapped[str | None] = mapped_column(default=None)
    # running | completed | failed | skipped(未获授权,未发包)
    status: Mapped[str] = mapped_column(default="running")
    # Authorization / skip reason from the scope gate (REASON_* constants),
    # or an engine-level failure summary. NULL on a clean completed run.
    skip_reason: Mapped[str | None] = mapped_column(default=None)
    # Per-engine results: [{"engine","status","findings","elapsed_seconds",
    # "message"}]. JSON keeps this flexible as more DAST engines land without
    # a schema change per engine.
    engines: Mapped[list] = mapped_column(JSON, default=list)
    findings_total: Mapped[int] = mapped_column(default=0)
    triggered_by: Mapped[str | None] = mapped_column(default=None)
    started_at: Mapped[datetime] = mapped_column()
    finished_at: Mapped[datetime | None] = mapped_column(default=None)


class AiHuntCategoryRow(Base):
    """One row per AI HuntCategory — the editable, DB-backed source of the
    AI scan's category set (FEAT-017 phase A).

    Previously the categories were Python constants in
    app/services/engines/ai/categories.py (DEFAULT_CATEGORIES +
    OWASP_LLM_TOP10). This table makes them frontend-visible and
    editable (prompt text, enable/disable, add custom categories) with
    hot-reload — the AI engine reads this table each scan, so edits apply
    on the next scan without a restart.

    Zero-regression rollout: the builtin categories are idempotently
    seeded (per name) on startup from the code constants, so day-one
    content is byte-identical. If the table is empty (fresh/test DB), the
    loader falls back to the code constants — see
    app/services/engines/ai/category_store.py.

    `system_prompt` / `user_prompt_template` store the FINAL assembled
    strings (the `__TECH_STACK__` sentinel is still substituted at scan
    time). The rule-mapping columns (`owasp_refs` / `cwes` /
    `asvs_chapters`) carry what was `CATEGORY_TO_QUERIES` so the reference
    rules injected per category are editable too.
    """

    __tablename__ = "ai_hunt_categories"
    __table_args__ = (
        UniqueConstraint("name", name="uq_ai_hunt_category_name"),
        Index("ix_ai_hunt_category_enabled", "enabled"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column()                # stable snake_case id
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # True for the OWASP LLM Top-10 set — appended only when the scanned
    # code is detected to use an LLM (parity with the old
    # extra_categories_if_llm behavior).
    is_llm_category: Mapped[bool] = mapped_column(Boolean, default=False)

    system_prompt: Mapped[str] = mapped_column(Text)
    user_prompt_template: Mapped[str] = mapped_column(Text)
    prompt_version: Mapped[str] = mapped_column(default="v1")

    # Skill-selection metadata (DiskSkillLoader.select scoring axes).
    skill_subdomains: Mapped[list] = mapped_column(JSON, default=list)
    mitre_attack_techniques: Mapped[list] = mapped_column(JSON, default=list)
    nist_csf_subcategories: Mapped[list] = mapped_column(JSON, default=list)
    d3fend_techniques: Mapped[list] = mapped_column(JSON, default=list)
    skill_keywords: Mapped[list] = mapped_column(JSON, default=list)

    # Category → reference-rule mapping (was rules.registry.CATEGORY_TO_QUERIES).
    owasp_refs: Mapped[list] = mapped_column(JSON, default=list)
    cwes: Mapped[list] = mapped_column(JSON, default=list)
    asvs_chapters: Mapped[list] = mapped_column(JSON, default=list)

    source: Mapped[str] = mapped_column(default="builtin")   # builtin | custom
    sort_order: Mapped[int] = mapped_column(default=0)
    updated_at: Mapped[datetime] = mapped_column()
    updated_by: Mapped[str | None] = mapped_column(default=None)


class AiCustomRuleRow(Base):
    """An operator-authored reference rule (FEAT-021 phase B2).

    The built-in rule corpus (master_rules.json + ASVS) is file-backed and
    read-only. This table lets the console ADD custom rules that merge into
    the same RulesRegistry (via rules.custom_store.DbRuleSource) so they:
      - show up in `GET /admin/ai/rules` alongside builtins (source='custom'),
      - get injected into a category's prompt when their cwes/owasp/asvs
        match that category's mapping (`_get_rules_block`),
    with hot-reload: writes refresh an in-memory snapshot + invalidate the
    scanner so the next scan picks them up (no restart).

    `rule_id` is operator-chosen and unique within custom rules.
    """

    __tablename__ = "ai_custom_rules"
    __table_args__ = (
        UniqueConstraint("rule_id", name="uq_ai_custom_rule_id"),
        Index("ix_ai_custom_rule_enabled", "enabled"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column()
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    title: Mapped[str] = mapped_column()
    description: Mapped[str] = mapped_column(Text)
    license: Mapped[str] = mapped_column(default="")
    cwes: Mapped[list] = mapped_column(JSON, default=list)
    owasp_refs: Mapped[list] = mapped_column(JSON, default=list)
    asvs_refs: Mapped[list] = mapped_column(JSON, default=list)
    languages: Mapped[list] = mapped_column(JSON, default=list)
    severity: Mapped[str | None] = mapped_column(default=None)
    level: Mapped[str | None] = mapped_column(default=None)
    source_url: Mapped[str | None] = mapped_column(default=None)
    updated_at: Mapped[datetime] = mapped_column()
    updated_by: Mapped[str | None] = mapped_column(default=None)


class ServiceProfileRow(Base):
    """Operator-authored, service-level project understanding (FEAT-022).

    Services come from the manifest YAML (no DB row), and per-interface
    business fields are AI-filled. There was no place for a human to write
    "what this service is / its business context" at the service level.
    This table holds that, folded into `build_ai_context` so the AI scan
    (and risk-classify) sees it. One row per service.
    """

    __tablename__ = "service_profiles"
    __table_args__ = (
        UniqueConstraint("project", "service_name", name="uq_service_profile_name"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    service_name: Mapped[str] = mapped_column()
    # Multi-project scoping (FEAT-025 / ADR-0019). Denormalized project key
    # so every service-domain row is isolated + filterable per project.
    project: Mapped[str] = mapped_column(default="default", index=True)
    business_summary: Mapped[str | None] = mapped_column(Text, default=None)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    updated_at: Mapped[datetime] = mapped_column()
    updated_by: Mapped[str | None] = mapped_column(default=None)


class ProjectRow(Base):
    """A project — the top scoping level (FEAT-024 / multi-project M1).

    Previously the whole deployment was one project (one manifest YAML). This
    table lets the console register multiple projects; each owns a set of
    `services`. `key` is a stable slug used as the scoping dimension across
    the schema (findings/interfaces/... gain a `project` column in M2). The
    existing single-project data migrates under the seeded `default` project.
    """

    __tablename__ = "projects"
    __table_args__ = (
        UniqueConstraint("key", name="uq_project_key"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    key: Mapped[str] = mapped_column()                 # stable slug, e.g. "default"
    name: Mapped[str] = mapped_column()
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column()
    created_by: Mapped[str | None] = mapped_column(default=None)


class ServiceRecordRow(Base):
    """A service belonging to a project — DB-managed replacement for the
    manifest YAML's Service entries (FEAT-024 M1).

    At startup the YAML manifest is imported here once (under `default`), and
    the runtime `ServiceGroupManifest` is assembled FROM this table, so the
    webhook/mapper/scan path is unchanged. Console CRUD on this table adds
    projects/services without editing files. Mirrors the pydantic
    `app.models.Service` fields + `project` / `group_name` scoping.
    """

    __tablename__ = "services"
    __table_args__ = (
        UniqueConstraint("project", "name", name="uq_service_project_name"),
        Index("ix_service_project", "project"),
        Index("ix_service_repo", "repo_url"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    project: Mapped[str] = mapped_column()             # FK-by-value → projects.key
    group_name: Mapped[str] = mapped_column()          # ServiceGroup.name
    name: Mapped[str] = mapped_column()
    repo_url: Mapped[str] = mapped_column()
    ref: Mapped[str] = mapped_column(default="main")
    path_in_repo: Mapped[str] = mapped_column(default=".")
    language: Mapped[str | list] = mapped_column(JSON, default="unknown")   # str or list[str]
    framework: Mapped[str | None] = mapped_column(default=None)
    service_type: Mapped[str] = mapped_column(default="service")
    internal_url: Mapped[str | None] = mapped_column(default=None)
    # DAST target base URL (FEAT-033 / DISC-005 线二). The reachable-from-
    # scanner address active DAST engines (nuclei/ZAP/...) hit, kept separate
    # from `internal_url` (which is a cluster-internal identifier used for
    # cross-service host matching and may not be reachable). NULL → this
    # service has no DAST target; the scope gate refuses to scan it.
    dast_target_url: Mapped[str | None] = mapped_column(default=None)
    # spring.application.name (or equivalent) derived from source at scan time.
    # Used to resolve cross-service Feign edges whose logical target id differs
    # from this repo/manifest `name` (e.g. repo `audit-investigation` runs as
    # app `audit`). See services/cross_link.py. NULL until first scanned.
    app_name: Mapped[str | None] = mapped_column(default=None)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column()
    updated_at: Mapped[datetime] = mapped_column()


class ProjectConfigRow(Base):
    """Per-project override of a scan-config Settings field (FEAT-027 / M3).

    Same sparse pattern as `app_config` but scoped to one project: a row exists
    only for a field a project explicitly overrides. Effective value for a
    project = this row's `value` if present, else the global `settings.<key>`.
    Only the keys in `project_config_store.PER_PROJECT_KEYS` are overridable
    (verify toggle/severities/concurrency); category/rules/skills stay global.
    """

    __tablename__ = "project_config"
    __table_args__ = (
        UniqueConstraint("project", "key", name="uq_project_config"),
        Index("ix_project_config_project", "project"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    project: Mapped[str] = mapped_column()
    key: Mapped[str] = mapped_column()
    value: Mapped[dict | list | str | int | float | bool | None] = mapped_column(
        JSON, default=None,
    )
    updated_at: Mapped[datetime] = mapped_column()
    updated_by: Mapped[str | None] = mapped_column(default=None)


class ServiceSystemProfileRow(Base):
    """Derived, system-level profile of a scanned target service (FEAT / 系统画像).

    A single "system view" that aggregates the four dimensions the console
    previously only had scattered across other tables:
      - 系统框架 (framework):  languages / framework / version / key deps /
        architecture layers — genuinely NEW, derived here (nothing else stores it).
      - 技术流程 (flow):       outbound / cross-service topology + AI-named key
        request flows — NEW as a persisted artifact (call-graph was transient).
      - 暴露面 (surface):      endpoint aggregates that REFERENCE service_interfaces
        by id (sensitive_interface_ids, counts) — no interface rows are copied.
      - 风险点 (risks):        finding aggregates that REFERENCE findings by id
        (top_finding_ids, severity counts, themes) — no finding rows are copied.
    Plus an AI-written `narrative`. Referencing (not duplicating) existing detail
    keeps a single source of truth (no double-track).

    One row per (project, service_name, sha). The row itself is the resume
    marker: a scan skips regeneration when a current-`generator_version` row for
    the sha already exists. Regenerated in-scan (system_profile stage) or on
    demand via the admin regenerate endpoint.
    """

    __tablename__ = "service_system_profiles"
    __table_args__ = (
        UniqueConstraint(
            "project", "service_name", "sha", name="uq_system_profile",
        ),
        Index("ix_system_profile_service_sha", "service_name", "sha"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    service_name: Mapped[str] = mapped_column()
    # Multi-project scoping (FEAT-025 / ADR-0019).
    project: Mapped[str] = mapped_column(default="default", index=True)
    sha: Mapped[str] = mapped_column()                   # commit SHA of the source pull

    # Four dimensions. JSON blobs; detail lives by-reference (interface / finding
    # ids) so the same fact is never stored twice. Shapes documented in
    # services/profiling/ (FrameworkFacts / SurfaceAgg / FlowAgg / RiskAgg).
    framework: Mapped[dict] = mapped_column(JSON, default=dict)
    surface: Mapped[dict] = mapped_column(JSON, default=dict)
    flow: Mapped[dict] = mapped_column(JSON, default=dict)
    risks: Mapped[dict] = mapped_column(JSON, default=dict)
    # 渗透视角(recon,FEAT-029 扩展):从确定性数据派生的入口点 / 信任边界 /
    # 注入点候选,给渗透测试打底。nullable=True 以兼容扩展前落库的旧行(读为 {})。
    recon: Mapped[dict | None] = mapped_column(JSON, default=dict)
    narrative: Mapped[str | None] = mapped_column(Text, default=None)

    # Resume / provenance. generator_version = PROFILE_VERSION fingerprint
    # (prompt + deterministic logic); a bump invalidates old rows so a fixed
    # generator re-runs on already-profiled shas.
    generator_version: Mapped[str] = mapped_column()
    model: Mapped[str | None] = mapped_column(default=None)
    input_tokens: Mapped[int | None] = mapped_column(default=None)
    output_tokens: Mapped[int | None] = mapped_column(default=None)
    generated_at: Mapped[datetime] = mapped_column()
