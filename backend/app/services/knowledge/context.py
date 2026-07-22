"""Build the AI prompt context for a service finding — ADR-0011 G5.

`build_ai_context()` is the single source of truth for "what context does
the AI see when working on a finding in this service". It assembles:

  1. Dev-authored knowledge docs (service_knowledge_docs)
  2. Interface inventory (service_interfaces)
  3. Outbound calls (service_outbound_calls)
  4. For cross-service findings: the same shape for related services

Output is a single markdown string suitable for placement in the LLM's
**system prompt**. The function enforces a hard char-budget so a runaway
CLAUDE.md doesn't blow the context window — over-budget content is
truncated with a clear marker.

Why one function: keeps prompt structure consistent across every AI call.
If a caller had to assemble it ad-hoc, prompts would drift between dedup,
false-positive, fix-suggestion — and AI judgements would drift with them.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    FindingRow,
    ServiceInterfaceRow,
    ServiceKnowledgeDocRow,
    ServiceOutboundCallRow,
    ServiceProfileRow,
)

logger = logging.getLogger(__name__)

# Char budget per ADR-0011 G7: ~30K tokens. Char-to-token ratio varies
# heavily by content:
#   - English / source code:     ~3.5-4 chars/token
#   - Chinese / CJK-heavy docs:  ~1.5-2 chars/token
# CLAUDE.md files in this project will be mostly Chinese, so we size the
# budget for the worst case (2 chars/token) → 60K chars ≈ 30K tokens.
# Truncation is char-based and deterministic; switch to a real tokenizer
# only when budget-near-the-edge becomes a frequent issue.
DEFAULT_CHAR_BUDGET = 60_000

# Reserve a slice of the budget for each related service so the primary
# service doesn't starve them out.
RELATED_SERVICE_CHAR_BUDGET = 15_000


@dataclass(frozen=True)
class ContextBudget:
    primary: int = DEFAULT_CHAR_BUDGET
    related: int = RELATED_SERVICE_CHAR_BUDGET


async def build_ai_context(
    session: AsyncSession,
    *,
    service_name: str,
    sha: str | None,
    related_services: list[str] | None = None,
    budget: ContextBudget = ContextBudget(),
    project: str = "default",
) -> str:
    """Assemble the AI context blob for a service finding.

    Args:
      session:           async DB session
      service_name:      the service the finding is in
      sha:               commit SHA used to pull knowledge docs (None →
                         skip docs section; useful only if the caller
                         can't determine SHA, e.g. ad-hoc replay)
      related_services:  for cross-service findings, names of other
                         services to also dump (knowledge docs only,
                         to keep the prompt focused)
      budget:            char-budget knobs (defaults from ADR-0011 G7)
      project:           multi-project scoping (FEAT-025) — all queries are
                         filtered to this project so context never mixes
                         another project's same-named service.
    """
    sections: list[str] = []
    sections.append(f"# Service Context: {service_name}")

    profile_text = await _render_service_profile(session, service_name, project=project)
    if profile_text:
        sections.append(profile_text)

    docs_text = await _render_service_knowledge(
        session, service_name, sha, budget.primary, project=project
    )
    sections.append(docs_text)

    interfaces_text = await _render_interfaces(session, service_name, project=project)
    sections.append(interfaces_text)

    outbound_text = await _render_outbound_calls(session, service_name, project=project)
    sections.append(outbound_text)

    if related_services:
        for related in related_services:
            if related == service_name:
                continue
            sections.append(f"# Related Service: {related}")
            related_docs = await _render_service_knowledge(
                session, related, sha=None, budget=budget.related,
                level=2, project=project,
            )
            sections.append(related_docs)

    return "\n\n".join(sections) + "\n"


# ── section renderers ────────────────────────────────────────────────


async def _fetch_historical_fp_bullets(
    session: AsyncSession,
    service_name: str,
    *,
    max_items: int = 15,
    max_chars_each: int = 220,
    project: str = "default",
) -> list[str]:
    """Pull recent FP-marked findings for this service and turn each into
    a one-line bullet suitable for the AI's "Confirmed past false
    positives" section (task #177).

    Each bullet: `<rule_id>` @ `<file>:<line>` — <note or message excerpt>.
    Recent FPs prioritised over older ones.
    """
    rows = (await session.scalars(
        select(FindingRow)
        .where(
            FindingRow.service_name == service_name,
            FindingRow.project == project,
            FindingRow.status == "closed",
            FindingRow.closed_reason == "fp",
        )
        .order_by(FindingRow.closed_at.desc())
        .limit(max_items)
    )).all()

    bullets: list[str] = []
    for r in rows:
        # Prefer the operator's closed_note (why-is-it-FP). Fall back to
        # the finding's original message — both worth showing the model.
        rationale = r.closed_note or r.message or ""
        rationale = " ".join(rationale.split())  # collapse whitespace
        if len(rationale) > max_chars_each:
            rationale = rationale[: max_chars_each - 3] + "..."
        loc = ""
        if r.file_path:
            file = r.file_path.split("/")[-1]
            loc = f" @ `{file}:{r.line_number or '?'}`"
        bullets.append(f"`{r.rule_id}`{loc} — {rationale}")
    return bullets


async def _render_service_profile(
    session: AsyncSession, service_name: str, level: int = 2,
    *, project: str = "default",
) -> str:
    """Render the operator-authored service-level profile (FEAT-022), or ''
    when none exists. Placed above knowledge docs so human intent leads."""
    row = (await session.scalars(
        select(ServiceProfileRow).where(
            ServiceProfileRow.service_name == service_name,
            ServiceProfileRow.project == project,
        )
    )).first()
    if row is None or not (row.business_summary or row.description):
        return ""
    h = "#" * level
    parts = [f"{h} Service Profile (operator-authored)"]
    if row.business_summary:
        parts.append(row.business_summary.strip())
    if row.description:
        parts.append(row.description.strip())
    return "\n\n".join(parts)


async def _render_service_knowledge(
    session: AsyncSession,
    service_name: str,
    sha: str | None,
    budget: int,
    level: int = 2,
    *, project: str = "default",
) -> str:
    """Render the dev-authored CLAUDE.md / docs/ai/*.md section.

    `sha` selects a specific commit's docs. If None, falls back to the
    most recently created rows for the service — Phase 1 callers should
    always pass sha; the None branch exists for ad-hoc tooling.
    """
    h = "#" * level
    header = f"{h} Business Knowledge"

    stmt = select(ServiceKnowledgeDocRow).where(
        ServiceKnowledgeDocRow.project == project,
        ServiceKnowledgeDocRow.service_name == service_name,
        # Only ai_context docs feed the AI scan (FEAT-018). user_doc/ops_doc
        # are stored for console visibility but must NOT enter the prompt.
        # NULL = legacy row (pre-FEAT-018) → treated as ai_context.
        or_(
            ServiceKnowledgeDocRow.classification == "ai_context",
            ServiceKnowledgeDocRow.classification.is_(None),
        ),
    )
    if sha is not None:
        stmt = stmt.where(ServiceKnowledgeDocRow.sha == sha)
    else:
        # Fallback: pick the most recent ingestion's docs
        stmt = stmt.order_by(ServiceKnowledgeDocRow.created_at.desc())
    stmt = stmt.order_by(ServiceKnowledgeDocRow.doc_path)

    rows = (await session.scalars(stmt)).all()

    # If no sha filter, restrict to the newest SHA we saw for this service
    if sha is None and rows:
        newest_sha = rows[0].sha
        rows = [r for r in rows if r.sha == newest_sha]

    if not rows:
        return (
            f"{header}\n\n"
            f"_No CLAUDE.md or docs/ai/ files found for service `{service_name}`. "
            f"Operate on code + interface metadata only._"
        )

    # Try to parse each doc into structured deployment tags. When at
    # least one doc yields a non-empty parse, prepend a HARD CONSTRAINTS
    # block — AI is told to apply these before pattern matching, which
    # cuts BOLA / BFLA false positives in single-admin deployments
    # without losing genuine findings (task #176).
    from .deployment_context import parse_and_merge

    deployment_ctx = parse_and_merge(
        (row.doc_path, row.content) for row in rows
    )

    # Augment with historical FP feedback (task #177): any finding the
    # operator previously marked `closed_reason='fp'` for this service
    # becomes a "Confirmed past false positives" bullet. AI is told to
    # skip patterns matching these.
    fp_bullets = await _fetch_historical_fp_bullets(session, service_name, project=project)
    if fp_bullets:
        deployment_ctx.known_fps.extend(
            b for b in fp_bullets if b not in deployment_ctx.known_fps
        )

    hard_constraints_block = (
        deployment_ctx.to_prompt_block() if not deployment_ctx.is_empty() else ""
    )

    chunks: list[str] = []
    if hard_constraints_block:
        chunks.append(hard_constraints_block)
        chunks.append("")
    chunks.append(header)
    chunks.append("")
    consumed = sum(len(c) for c in chunks)
    truncated_count = 0

    for row in rows:
        h2 = "#" * (level + 1)
        title = f"{h2} `{row.doc_path}`"
        prefix = f"_(source: {row.source}"
        if row.classification_reason:
            prefix += f", classifier: {row.classification_reason}"
        prefix += ")_"

        block = f"{title}\n{prefix}\n\n{row.content}\n"
        remaining = budget - consumed
        if remaining <= len(block):
            truncated = block[: max(0, remaining - 200)]
            chunks.append(
                truncated
                + "\n\n_…[truncated: char budget exceeded]_\n"
            )
            truncated_count = len(rows) - rows.index(row)
            logger.warning(
                "build_ai_context: truncated docs for service=%s sha=%s "
                "at budget=%d (%d docs unrendered)",
                service_name, sha, budget, truncated_count - 1,
            )
            break
        chunks.append(block)
        consumed += len(block)

    return "\n".join(chunks)


async def _render_interfaces(
    session: AsyncSession, service_name: str, *, project: str = "default",
) -> str:
    rows = list((await session.scalars(
        select(ServiceInterfaceRow)
        .where(
            ServiceInterfaceRow.service_name == service_name,
            ServiceInterfaceRow.project == project,
        )
    )).all())

    if not rows:
        return "## API Surface\n\n_No interfaces ingested for this service._"

    # Sort high-risk first (P0 → P1 → P2 → unrated) so the model sees the
    # endpoints that matter most at the top of the context window. Within a
    # risk tier, stable by path/method.
    _risk_order = {"P0": 0, "P1": 1, "P2": 2}
    rows.sort(key=lambda r: (
        _risk_order.get(r.risk_level or "", 9),
        r.path, r.http_method,
    ))

    lines = ["## API Surface", "", "### Endpoints", ""]
    for row in rows:
        handler = row.handler or "?"
        # Risk/sensitivity tags — only rendered once the risk phase has
        # populated them (null-safe; degrades gracefully pre-classification).
        tags = []
        if row.risk_level:
            tags.append(f"risk={row.risk_level}")
        if row.sensitivity:
            tags.append(f"sensitivity={row.sensitivity}")
        if row.op_type:
            tags.append(f"op={row.op_type}")
        tag_str = f"  [{' '.join(tags)}]" if tags else ""
        bits = [f"- `{row.http_method:6s} {row.path}`  →  `{handler}`{tag_str}"]
        if row.business_summary:
            bits.append(f"   - {row.business_summary}")
        lines.extend(bits)
    return "\n".join(lines)


async def _render_outbound_calls(
    session: AsyncSession, service_name: str, *, project: str = "default",
) -> str:
    stmt = (
        select(ServiceOutboundCallRow)
        .where(
            ServiceOutboundCallRow.service_name == service_name,
            ServiceOutboundCallRow.project == project,
        )
        .order_by(
            ServiceOutboundCallRow.target_host,
            ServiceOutboundCallRow.target_path,
        )
    )
    rows = (await session.scalars(stmt)).all()

    if not rows:
        return ""  # nothing to say; omit section entirely

    lines = ["## Outbound Calls", ""]
    for row in rows:
        host = row.target_host or "?"
        path = row.target_path or "?"
        method = row.http_method or "?"
        loc = row.caller_method or "?"
        lines.append(
            f"- `{method:6s} {host}{path}`  ←  `{loc}`  "
            f"[resolution={row.resolution}]"
        )
    return "\n".join(lines)
