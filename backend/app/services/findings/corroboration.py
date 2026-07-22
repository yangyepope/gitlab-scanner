"""Cross-engine corroboration — ADR-0016.

Groups findings produced by multiple engines that detected the same
logical vulnerability, so the platform can surface "≥2 engines agree
on this" as a high-confidence signal.

The signature is STRICT (ADR-0016 §1):

    file_path  AND  |line_a - line_b| <= 5  AND  cwe_id (non-NULL)

Findings without `cwe_id` never join — they remain singletons.

The join runs once per scan as the last step of the scanner (ADR-0016
§2). It is idempotent: stale `finding_groups` rows for the service are
deleted before recomputation.

Confidence levels (ADR-0016 §4):

    ≥1 AI engine AND ≥1 tool engine  → HIGH    (cross_type=True)
    ≥2 tool engines, no AI           → HIGH    (cross_type=False)
    AI Sonnet + AI Opus, no tool     → MEDIUM  (cross_type=False)
    Single engine                    → LOW     (cross_type=False)
"""
from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import FindingGroupRow, FindingRow

logger = logging.getLogger(__name__)


# ── Engine type classification (ADR-0016 §4) ────────────────────────


def _engine_kind(engine: str) -> str:
    """Classify an engine name as 'ai' or 'tool'.

    `ai_*` prefix is the AI bucket — this matches the production naming
    (`ai_sonnet`, `ai_opus`, future `ai_haiku`, ...). Everything else
    (`semgrep`, `codeql`, `trivy`, `spotbugs`, ...) is `tool`.
    """
    return "ai" if engine.startswith("ai_") else "tool"


# ── Signature ───────────────────────────────────────────────────────


# Line-bucket size: findings within ±LINE_WINDOW are joined.
LINE_WINDOW = 5


def _signature_for(file_path: str, line_number: int, cwe_id: str) -> str:
    """Deterministic signature for a (file, line, CWE) triple.

    Uses a `line // (LINE_WINDOW + 1)` bucket so two findings in the
    same bucket share a signature without us needing to do interval
    arithmetic in SQL. NB: this is a slight simplification of the
    "±5 either side" matching — bucket boundaries can split a real
    pair (e.g. lines 5 and 6 are in different buckets even though
    they're 1 line apart). The corroborator below explicitly handles
    that by also pairing each finding with the bucket BEFORE its own,
    so the practical effect is the spec's "±5".
    """
    bucket = line_number // (LINE_WINDOW + 1)
    return f"{file_path}:{bucket}:{cwe_id}"


@dataclass
class _GroupAccumulator:
    """A pending finding_groups row being built up in memory."""

    signature: str
    finding_ids: list[int] = field(default_factory=list)
    engines: set[str] = field(default_factory=set)
    rule_ids: set[str] = field(default_factory=set)

    @property
    def member_count(self) -> int:
        return len(self.finding_ids)

    @property
    def cross_type(self) -> bool:
        kinds = {_engine_kind(e) for e in self.engines}
        return "ai" in kinds and "tool" in kinds

    @property
    def confidence(self) -> str:
        kinds = {_engine_kind(e) for e in self.engines}
        has_ai = "ai" in kinds
        has_tool = "tool" in kinds

        if has_ai and has_tool:
            return "HIGH"                  # cross-type
        # Below: only one engine kind present.
        if len(self.engines) >= 2 and has_tool:
            return "HIGH"                  # ≥2 tool engines
        if len(self.engines) >= 2 and has_ai:
            return "MEDIUM"                # AI dual pass
        return "LOW"                       # singleton

    def to_row(self, service_name: str, now: datetime, project: str = "default") -> FindingGroupRow:
        # Engines / rule_ids stored sorted so two scans with the same
        # group produce byte-identical evidence JSON (useful for diffs).
        return FindingGroupRow(
            service_name=service_name,
            project=project,
            signature=self.signature,
            member_count=self.member_count,
            cross_type=self.cross_type,
            confidence=self.confidence,
            evidence={
                "engines": sorted(self.engines),
                "rule_ids": sorted(self.rule_ids),
            },
            created_at=now,
            updated_at=now,
        )


# ── Result + entry point ────────────────────────────────────────────


@dataclass
class CorroborationReport:
    """What corroboration did during one scan-finalize pass."""

    service_name: str
    findings_seen: int
    groups_created: int
    high_confidence_groups: int
    cross_type_groups: int


async def corroborate(
    session: AsyncSession,
    *,
    service_name: str,
    now: datetime | None = None,
    project: str = "default",
) -> CorroborationReport:
    """Compute + persist `finding_groups` for `service_name`.

    Idempotent:
      1. Delete all `finding_groups` rows for the service. The FK on
         `findings.finding_group_id` is SET NULL on delete, so existing
         findings simply lose their group pointer.
      2. Re-bucket all findings by signature (file + line bucket + CWE);
         "bucket-1" findings are also paired with the previous bucket
         so the effective window is ±LINE_WINDOW (see _signature_for
         docstring).
      3. Insert one group row per signature.
      4. Update findings.finding_group_id in a bulk UPDATE.

    Returns counts useful for the orchestrator's log line.
    """
    now = now or datetime.now()

    # ── 1. Wipe prior groups (FK SET NULL clears findings pointer) ──
    await session.execute(
        delete(FindingGroupRow).where(
            FindingGroupRow.service_name == service_name,
            FindingGroupRow.project == project,
        )
    )
    # Defensive: force-null any stragglers (shouldn't happen with FK,
    # but cheap to ensure).
    await session.execute(
        update(FindingRow)
        .where(FindingRow.service_name == service_name)
        .where(FindingRow.project == project)
        .where(FindingRow.finding_group_id.is_not(None))
        .values(finding_group_id=None)
    )

    # ── 2. Load findings for the service ────────────────────────────
    rows = (await session.execute(
        select(FindingRow).where(
            FindingRow.service_name == service_name,
            FindingRow.project == project,
        )
    )).scalars().all()

    # Sort by file_path then line for deterministic group ordering.
    rows = sorted(rows, key=lambda r: (
        r.file_path or "", r.line_number or 0, r.id,
    ))

    # ── 3. Bucket into groups ───────────────────────────────────────
    # Strategy: a finding's signature joins its own bucket AND (because
    # bucket boundaries can split a true ±5 pair) the previous bucket.
    # Two passes: (a) seed every signature with its own bucket;
    # (b) merge into earlier-bucket sigs whose key prefix matches.
    accumulators: dict[str, _GroupAccumulator] = {}

    def _join(sig: str, row: FindingRow) -> None:
        acc = accumulators.setdefault(sig, _GroupAccumulator(signature=sig))
        acc.finding_ids.append(row.id)
        acc.engines.add(row.engine)
        acc.rule_ids.add(row.rule_id)

    # Eligible rows (file/line/CWE all set). Singletons-by-rule below.
    eligible: list[tuple[FindingRow, str]] = []
    singletons: list[FindingRow] = []
    for r in rows:
        if r.file_path and r.line_number is not None and r.cwe_id:
            sig = _signature_for(r.file_path, r.line_number, r.cwe_id)
            eligible.append((r, sig))
        else:
            # Findings missing any of (file, line, cwe) become own group.
            singletons.append(r)

    # Pass A: join each row into its own bucket-sig.
    for r, sig in eligible:
        _join(sig, r)

    # Pass B: bridge the bucket-boundary case by also joining a row
    # whose line is within LINE_WINDOW of the previous bucket's top.
    # Concretely: if a row's `line_number % (LINE_WINDOW+1)` ≤ a small
    # threshold, attempt to merge with the previous-bucket signature.
    # Build a (file, cwe) → list of (sig, max_line) index first.
    bucket_index: dict[tuple[str, str], list[tuple[str, int, int]]] = defaultdict(list)
    for r, sig in eligible:
        bucket_num = r.line_number // (LINE_WINDOW + 1)
        bucket_index[(r.file_path, r.cwe_id)].append((sig, bucket_num, r.line_number))

    # For each row whose line is near the lower edge of its bucket
    # (line % (LINE_WINDOW+1) <= LINE_WINDOW), check if any sibling in
    # the (file, cwe) family lives in the previous bucket within ±5.
    # If so, merge the two accumulators.
    def _merge(into_sig: str, from_sig: str) -> None:
        if into_sig == from_sig:
            return
        src = accumulators.pop(from_sig, None)
        if src is None:
            return
        dst = accumulators.setdefault(into_sig, _GroupAccumulator(signature=into_sig))
        dst.finding_ids.extend(src.finding_ids)
        dst.engines.update(src.engines)
        dst.rule_ids.update(src.rule_ids)

    for r, sig in eligible:
        my_bucket = r.line_number // (LINE_WINDOW + 1)
        # Look for sibling rows in the same (file, cwe) family within ±5.
        for sib_sig, sib_bucket, sib_line in bucket_index[(r.file_path, r.cwe_id)]:
            if sib_sig == sig:
                continue
            if abs(sib_line - r.line_number) > LINE_WINDOW:
                continue
            # Both rows belong together. Merge sib_sig into sig (canonical
            # = lower signature string, for stable choice).
            keep, drop = sorted((sig, sib_sig))
            _merge(keep, drop)
            # Refresh `sig` to the kept signature in case it changed
            sig = keep

    # Pass C: singletons (no file/line/CWE) — one accumulator each.
    for r in singletons:
        # Use a per-finding unique sig so they never join each other.
        sig = f"__singleton__:{r.id}"
        _join(sig, r)

    # ── 4. Persist groups + bulk-update finding_group_id ────────────
    high_count = 0
    cross_count = 0
    finding_to_group: dict[int, int] = {}
    for acc in accumulators.values():
        row = acc.to_row(service_name, now, project)
        session.add(row)
        await session.flush()           # need row.id for the FK back-fill
        for fid in acc.finding_ids:
            finding_to_group[fid] = row.id
        if acc.confidence == "HIGH":
            high_count += 1
        if acc.cross_type:
            cross_count += 1

    # Group findings by their target group_id to do batched updates.
    by_group: dict[int, list[int]] = defaultdict(list)
    for fid, gid in finding_to_group.items():
        by_group[gid].append(fid)
    for gid, fids in by_group.items():
        await session.execute(
            update(FindingRow)
            .where(FindingRow.id.in_(fids))
            .values(finding_group_id=gid)
        )

    report = CorroborationReport(
        service_name=service_name,
        findings_seen=len(rows),
        groups_created=len(accumulators),
        high_confidence_groups=high_count,
        cross_type_groups=cross_count,
    )
    logger.info(
        "corroboration done — service=%s findings=%d groups=%d "
        "high=%d cross_type=%d",
        service_name, report.findings_seen, report.groups_created,
        report.high_confidence_groups, report.cross_type_groups,
    )
    return report
