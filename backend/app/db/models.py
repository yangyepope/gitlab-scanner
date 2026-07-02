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
    UniqueConstraint,
    ForeignKey,
    Index,
)
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base


class ServiceInterfaceRow(Base):
    """One row per (service, http_method, path) — a single API endpoint."""

    __tablename__ = "service_interfaces"
    __table_args__ = (
        UniqueConstraint("service_name", "http_method", "path", name="uq_interface"),
        Index("ix_interfaces_service", "service_name"),
        Index("ix_interfaces_risk", "risk_level"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # Identity — service.name from manifest YAML (no FK; manifest may live elsewhere)
    service_name: Mapped[str] = mapped_column(index=True)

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
            "service_name", "sha", "doc_path", name="uq_knowledge_doc"
        ),
        Index("ix_knowledge_service_sha", "service_name", "sha"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    service_name: Mapped[str] = mapped_column()
    sha: Mapped[str] = mapped_column()                   # commit SHA of the source pull
    doc_path: Mapped[str] = mapped_column()              # relative to service root
    content: Mapped[str] = mapped_column()               # raw markdown
    content_hash: Mapped[str] = mapped_column()          # SHA-256 of content, for cache hit

    # How was this doc selected for ingestion?
    source: Mapped[str] = mapped_column()                # "convention" | "ai_detected"
    classification_reason: Mapped[str | None] = mapped_column(default=None)
    classifier_prompt_version: Mapped[str | None] = mapped_column(default=None)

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
            "service_name", "interface_fqn", name="uq_feign_iface"
        ),
        Index("ix_feign_iface_service", "service_name"),
        Index("ix_feign_iface_target", "target_service"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # The service that declares this Feign client (lives in service's *-client module)
    service_name: Mapped[str] = mapped_column()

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
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    # Identity (ADR-0013 Q2 — synthetic, Python-computed)
    dedup_key: Mapped[str] = mapped_column()

    # What service this finding belongs to
    service_name: Mapped[str] = mapped_column()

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


class ScanRunRow(Base):
    """One row per (service, sha, started_at) — scan-level checkpoint.

    Lets a crashed/interrupted scan resume: next scan of the same
    (service, sha) loads the previous run's `engines_completed`
    + `phases_completed` and skips those steps.

    Lifecycle:
      - `status='running'` on entry, stays running while phases tick off
      - `status='completed'` when __call__ returns cleanly
      - `status='crashed'` is INFERRED by the resume reader (any
        running row >24h old → treat as crashed, take it over)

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
    sha: Mapped[str] = mapped_column()
    started_at: Mapped[datetime] = mapped_column()
    finished_at: Mapped[datetime | None] = mapped_column(default=None)
    status: Mapped[str] = mapped_column(default="running")
    # List of engine class names that finished cleanly ('SemgrepEngine', ...)
    engines_completed: Mapped[list] = mapped_column(JSON, default=list)
    # Free-form phase markers — knowledge_done, dep_analysis_done, etc.
    phases_completed: Mapped[dict] = mapped_column(JSON, default=dict)
    # Number of times this row has been resumed (debug aid).
    resume_count: Mapped[int] = mapped_column(default=0)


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
    sha: Mapped[str] = mapped_column()
    interface_id: Mapped[int] = mapped_column()
    prompt_version: Mapped[str] = mapped_column()
    finished_at: Mapped[datetime] = mapped_column()
    # 'completed' | 'failed' (LLM call failed but recorded so resume doesn't
    # retry forever) | 'prefilter' (rule-based, no LLM call).
    outcome: Mapped[str] = mapped_column(default="completed")
