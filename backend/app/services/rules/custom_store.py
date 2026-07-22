"""DB-backed custom rules → RulesRegistry bridge (FEAT-021 phase B2).

The registry's `RuleSource.iter_rules()` is SYNC, but custom rules live in
an ASYNC DB. Bridge with an in-memory snapshot:

  - `refresh_custom_rules(session)` (async) reloads enabled rows into the
    module-level snapshot. Called on startup and after every custom-rule
    write.
  - `DbRuleSource.iter_rules()` (sync) just returns the snapshot, so it
    plugs into `build_default_registry()` like any other source.

This mirrors config_store's "push onto a process-global, rebuild consumers"
pattern. After a write the caller also invalidates the scanner (rebuilds
its registry) and clears the admin read-registry cache so both re-read the
fresh snapshot.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AiCustomRuleRow

from .source import RuleRecord

# Process-global snapshot of enabled custom rules (list[RuleRecord]).
_SNAPSHOT: list[RuleRecord] = []


def _row_to_record(row: AiCustomRuleRow) -> RuleRecord:
    return RuleRecord(
        source="custom",
        rule_id=row.rule_id,
        title=row.title,
        description=row.description,
        license=row.license or "",
        cwes=tuple(row.cwes or ()),
        owasp_refs=tuple(row.owasp_refs or ()),
        asvs_refs=tuple(row.asvs_refs or ()),
        languages=tuple(row.languages or ()),
        severity=row.severity,
        level=row.level,
        source_url=row.source_url,
    )


def custom_rules_snapshot() -> list[RuleRecord]:
    """Sync accessor for the current snapshot (used by DbRuleSource)."""
    return list(_SNAPSHOT)


async def refresh_custom_rules(session: AsyncSession) -> int:
    """Reload enabled custom rules from the DB into the snapshot.

    Returns the number of rules loaded. Idempotent; safe to call on startup
    and after each write."""
    rows = (
        await session.scalars(
            select(AiCustomRuleRow)
            .where(AiCustomRuleRow.enabled.is_(True))
            .order_by(AiCustomRuleRow.rule_id)
        )
    ).all()
    snap = [_row_to_record(r) for r in rows]
    _SNAPSHOT.clear()
    _SNAPSHOT.extend(snap)
    return len(snap)


class DbRuleSource:
    """RuleSource adapter over the in-memory custom-rules snapshot."""

    name = "custom"

    def iter_rules(self) -> list[RuleRecord]:
        return custom_rules_snapshot()
