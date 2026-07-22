"""Findings writer — see ADR-0013.

Three concerns, three functions:

  - `compute_dedup_key()` — Python-side identity, see ADR-0013 §2
  - `upsert_finding()`    — engine writes (insert new / update last_seen)
  - `add_verdict()`       — AI / human verdict (1:N history, manages is_current)
  - `close_finding()`     — lifecycle transition open → closed + reason

All functions run inside the caller's session; no implicit commits.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    FindingInterfaceLinkRow,
    FindingRow,
    FindingScanRunRow,
    FindingVerdictRow,
)


# ── dedup key ────────────────────────────────────────────────────────


@dataclass
class ScanVerdictInput:
    """A scan-time verifier verdict carried alongside a FindingInput.

    Transport only — NOT persisted on the finding row. RealScanner reads it
    after upsert and writes a `finding_verdicts(layer="scan")` row, so the
    verifier's judgment lives in the same table as post_process verdicts
    (single source of truth; supersedes the old raw_output['verifier'] blob).
    """

    verdict: str        # true_positive | false_positive
    confidence: str     # high | medium | low
    reasoning: str | None = None


@dataclass
class FindingInput:
    """Minimal payload an engine produces for one finding.

    Mirrors the subset of FindingRow that engines must supply; AI fields,
    lifecycle fields, and `first_seen_*` are managed by the writer.
    """

    service_name: str
    engine: str
    rule_id: str
    severity: str
    # Multi-project scoping (FEAT-025). Set by RealScanner/AIEngine from the
    # ServiceChange's service.project; folded into dedup_key so two projects
    # with a same-named service never collide on one finding row.
    project: str = "default"
    file_path: str | None = None
    line_number: int | None = None
    message: str | None = None
    cwe_id: str | None = None
    cve_id: str | None = None
    raw_output: dict | list | None = None
    # Optional: engines (notably the AI per-interface engine) can directly
    # name the interface this finding belongs to. When set, RealScanner
    # uses it instead of running the L2 containment heuristic on file:line.
    # Per ADR-0015 §4: AI per-interface scope makes interface_id directly
    # knowable; for tools (Semgrep/CodeQL/Trivy) this stays None and L2
    # attribution fills in.
    interface_id: int | None = None
    # Transient (not a DB column): scan-time verifier verdict, written to
    # finding_verdicts(layer="scan") by RealScanner after upsert.
    scan_verdict: "ScanVerdictInput | None" = None


def normalize_cwe(cwe_id: str | None) -> str | None:
    """Canonicalize a CWE id to `CWE-<int>` (no zero padding).

    Engines disagree on formatting — CodeQL SARIF tags yield `CWE-022`
    while Trivy/AI emit `CWE-22` — and the ADR-0016 corroboration
    signature compares these as strings, so the same CWE never joined
    across engines (FIX-002). Single normalization point: every write
    goes through `upsert_finding`, which calls this.

    Tolerates `cwe-89`, `CWE-089`, bare `89`; anything non-conforming is
    returned stripped-as-is (better to keep odd data visible than drop it).
    """
    if not cwe_id:
        return None
    text = cwe_id.strip()
    m = re.fullmatch(r"(?i)(?:CWE-)?0*(\d+)", text)
    if not m:
        return text or None
    return f"CWE-{int(m.group(1))}"


def compute_dedup_key(f: FindingInput) -> str:
    """ADR-0013 §2 — Python-side dedup key.

    Stable, deterministic, NULL-safe (substitutes "-" for missing parts).
    Same on SQLite and Postgres because the `UNIQUE` constraint sees a
    pre-computed string.
    """
    return "|".join([
        f.project,
        f.service_name,
        f.engine,
        f.rule_id,
        f.file_path or "-",
        str(f.line_number) if f.line_number is not None else "-",
    ])


# ── upsert ───────────────────────────────────────────────────────────


@dataclass
class UpsertOutcome:
    """What happened on one upsert call."""

    finding_id: int
    inserted: bool   # True = new row, False = existing row updated


async def upsert_finding(
    session: AsyncSession,
    *,
    finding: FindingInput,
    sha: str,
    scan_run_id: int | None = None,
    now: datetime | None = None,
) -> UpsertOutcome:
    """Insert a new finding or refresh an existing one's `last_seen_*`.

    Updating an existing row:
      - last_seen_at = now
      - last_seen_sha = sha
      - last_seen_scan_run_id = scan_run_id(本次扫描的 run,支撑「最近 N 次」过滤)
      - severity / message / raw_output refreshed (engines may improve them)
      - status / closed_reason / verdict UNCHANGED — lifecycle is sticky

    If a finding was previously `closed` but the scanner is seeing it
    again, the row is NOT auto-reopened — call `reopen_finding()`
    explicitly. This avoids accidentally re-surfacing suppressed
    findings every time the scanner runs.
    """
    if now is None:
        now = datetime.now()

    cwe = normalize_cwe(finding.cwe_id)
    key = compute_dedup_key(finding)
    existing = (await session.scalars(
        select(FindingRow).where(FindingRow.dedup_key == key)
    )).first()

    if existing is None:
        row = FindingRow(
            dedup_key=key,
            service_name=finding.service_name,
            project=finding.project,
            engine=finding.engine,
            rule_id=finding.rule_id,
            severity=finding.severity,
            file_path=finding.file_path,
            line_number=finding.line_number,
            message=finding.message,
            cwe_id=cwe,
            cve_id=finding.cve_id,
            raw_output=finding.raw_output,
            first_seen_at=now,
            last_seen_at=now,
            first_seen_sha=sha,
            last_seen_sha=sha,
            last_seen_scan_run_id=scan_run_id,
            status="open",
        )
        session.add(row)
        await session.flush()
        # 登记本次扫描的观测(支撑「按扫描次数看真实产出」)
        await _record_observation(
            session, finding_id=row.id, scan_run_id=scan_run_id, now=now)
        return UpsertOutcome(finding_id=row.id, inserted=True)

    # Refresh source-extracted fields. Lifecycle untouched.
    existing.last_seen_at = now
    existing.last_seen_sha = sha
    # 只有本次扫描确实在 scan_run 上下文里才刷新(离线/无 run 场景保留旧值)
    if scan_run_id is not None:
        existing.last_seen_scan_run_id = scan_run_id
    existing.severity = finding.severity
    existing.message = finding.message
    existing.cwe_id = cwe
    existing.cve_id = finding.cve_id
    existing.raw_output = finding.raw_output
    await session.flush()
    # 已存在的 finding 本次又被扫到,同样登记一次观测
    await _record_observation(
        session, finding_id=existing.id, scan_run_id=scan_run_id, now=now)
    return UpsertOutcome(finding_id=existing.id, inserted=False)


async def _record_observation(
    session: AsyncSession,
    *,
    finding_id: int,
    scan_run_id: int | None,
    now: datetime,
) -> None:
    """登记「该 finding 在本次 scan_run 被观测到」。仅当 scan_run_id 存在时生效。

    幂等:同一 (finding, scan_run) 只记一行(多引擎命中同一指纹也只记一次),
    与 upsert 的 last_seen 刷新互补 —— last_seen 只保留最后一次,本表记每一次,
    从而能精确回答「第 N 次扫描产出了哪些 finding」。select-then-insert 与
    link_finding_to_interface 同惯例(唯一约束 uq_finding_scan_run 兜底)。
    """
    if scan_run_id is None:
        return
    existing = (await session.scalars(
        select(FindingScanRunRow).where(
            FindingScanRunRow.finding_id == finding_id,
            FindingScanRunRow.scan_run_id == scan_run_id,
        )
    )).first()
    if existing is not None:
        return
    session.add(FindingScanRunRow(
        finding_id=finding_id,
        scan_run_id=scan_run_id,
        observed_at=now,
    ))
    await session.flush()


# ── verdict ──────────────────────────────────────────────────────────


VerdictLiteral = Literal["true_positive", "false_positive", "needs_review"]
ConfidenceLiteral = Literal["high", "medium", "low"]
LayerLiteral = Literal["scan", "post_process", "human"]


async def add_verdict(
    session: AsyncSession,
    *,
    finding_id: int,
    verdict: VerdictLiteral,
    confidence: ConfidenceLiteral,
    layer: LayerLiteral,
    reasoning: str | None = None,
    fix_suggestion: str | None = None,
    model: str | None = None,
    prompt_version: str | None = None,
    now: datetime | None = None,
) -> FindingVerdictRow:
    """Append a verdict, demoting the previous current one (if any).

    Atomic within the caller's transaction:
      1. UPDATE finding_verdicts SET is_current=false WHERE finding_id=? AND is_current=true
      2. INSERT new row with is_current=true
    """
    if now is None:
        now = datetime.now()

    # Demote previous current verdict(s) for this finding.
    await session.execute(
        update(FindingVerdictRow)
        .where(
            FindingVerdictRow.finding_id == finding_id,
            FindingVerdictRow.is_current.is_(True),
        )
        .values(is_current=False)
    )

    row = FindingVerdictRow(
        finding_id=finding_id,
        verdict=verdict,
        confidence=confidence,
        reasoning=reasoning,
        fix_suggestion=fix_suggestion,
        layer=layer,
        model=model,
        prompt_version=prompt_version,
        is_current=True,
        created_at=now,
    )
    session.add(row)
    await session.flush()
    return row


# ── lifecycle ────────────────────────────────────────────────────────


CloseReasonLiteral = Literal[
    "fp", "fixed", "suppressed", "wontfix", "auto_stale", "duplicate",
    "ai_false_positive",
]


async def close_finding(
    session: AsyncSession,
    *,
    finding_id: int,
    reason: CloseReasonLiteral,
    by: str,
    note: str | None = None,
    now: datetime | None = None,
) -> None:
    """Transition open → closed. Idempotent: closing an already-closed
    finding overwrites the close metadata (use case: change reason).
    """
    if now is None:
        now = datetime.now()
    await session.execute(
        update(FindingRow)
        .where(FindingRow.id == finding_id)
        .values(
            status="closed",
            closed_reason=reason,
            closed_at=now,
            closed_by=by,
            closed_note=note,
        )
    )


async def reopen_finding(
    session: AsyncSession,
    *,
    finding_id: int,
) -> None:
    """Transition closed → open, clearing close metadata.

    Use cases:
      - User mis-suppressed and is undoing
      - Code was marked fixed but scanner reports it again → reopen
        explicitly (writer doesn't auto-reopen on scan)
    """
    await session.execute(
        update(FindingRow)
        .where(FindingRow.id == finding_id)
        .values(
            status="open",
            closed_reason=None,
            closed_at=None,
            closed_by=None,
            closed_note=None,
        )
    )


# ── N:M finding-interface links (ADR-0015 §12) ───────────────────────


ViaLiteral = Literal[
    "direct_handler",        # finding line is inside the handler method body
    "transitive_call",       # reached via call chain (CodeQL graph)
    "cross_service_feign",   # reached via Feign cross-service call
]


async def link_finding_to_interface(
    session: AsyncSession,
    *,
    finding_id: int,
    interface_id: int,
    via: ViaLiteral,
    now: datetime | None = None,
) -> FindingInterfaceLinkRow:
    """Idempotent: re-linking same (finding, interface) returns existing row
    without changing `via` (first link wins; you can `unlink_finding_from_interface`
    + re-link to change `via`).
    """
    if now is None:
        now = datetime.now()

    existing = (await session.scalars(
        select(FindingInterfaceLinkRow).where(
            FindingInterfaceLinkRow.finding_id == finding_id,
            FindingInterfaceLinkRow.interface_id == interface_id,
        )
    )).first()
    if existing is not None:
        return existing

    row = FindingInterfaceLinkRow(
        finding_id=finding_id,
        interface_id=interface_id,
        via=via,
        created_at=now,
    )
    session.add(row)
    await session.flush()
    return row


async def unlink_finding_from_interface(
    session: AsyncSession,
    *,
    finding_id: int,
    interface_id: int,
) -> int:
    """Returns the number of rows deleted (0 or 1)."""
    from sqlalchemy import delete as sa_delete
    result = await session.execute(
        sa_delete(FindingInterfaceLinkRow).where(
            FindingInterfaceLinkRow.finding_id == finding_id,
            FindingInterfaceLinkRow.interface_id == interface_id,
        )
    )
    return result.rowcount or 0


async def interfaces_for_finding(
    session: AsyncSession, finding_id: int
) -> list[tuple[int, str]]:
    """Returns [(interface_id, via), ...] for all interfaces this finding affects."""
    stmt = (
        select(
            FindingInterfaceLinkRow.interface_id,
            FindingInterfaceLinkRow.via,
        )
        .where(FindingInterfaceLinkRow.finding_id == finding_id)
        .order_by(FindingInterfaceLinkRow.interface_id)
    )
    rows = (await session.execute(stmt)).all()
    return [(r[0], r[1]) for r in rows]


async def findings_for_interface(
    session: AsyncSession, interface_id: int
) -> list[int]:
    """Returns the list of finding_ids that affect this interface."""
    stmt = (
        select(FindingInterfaceLinkRow.finding_id)
        .where(FindingInterfaceLinkRow.interface_id == interface_id)
        .order_by(FindingInterfaceLinkRow.finding_id)
    )
    rows = (await session.scalars(stmt)).all()
    return list(rows)
