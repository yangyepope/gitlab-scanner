"""Per-project scan-config overrides (FEAT-027 / multi-project M3).

Global scan config lives on the `settings` singleton (optionally overridden
process-wide via `config_store`/`app_config`). This module adds a *per-project*
layer on top: a project may override a small set of scan-behaviour knobs, and
its effective value = its `project_config` row if present, else the global
`settings.<key>`.

Deliberately scoped: only the keys in `PER_PROJECT_KEYS` are overridable —
the ones the AI engine reads at scan time and can resolve per target project
(verify toggle / verify severities / AI concurrency). AI categories, custom
rules and skills stay **global** (shared across projects); model / dual-pass
are baked at engine-construction time and stay global too. Exposing a key here
that the scan path doesn't actually consume per-project would be a silent gap
(a setting that looks effective but isn't) — so the set is intentionally the
exact keys wired in `AIEngine.scan`.

Value validation reuses `config_store._coerce` so a per-project override is
type/constraint-checked against the same Settings field as the global value.
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.db.models import ProjectConfigRow
from app.services.config_store import ConfigError, _coerce

logger = logging.getLogger(__name__)


# The exact scan-config keys a project may override. Each is read at scan time
# in AIEngine.scan (see resolve_scan_config below) — keep this set == what's
# actually wired, so nothing here is a no-op override.
PER_PROJECT_KEYS: tuple[str, ...] = (
    "AI_ENGINE_VERIFY",
    "AI_ENGINE_VERIFY_SEVERITIES",
    "AI_ENGINE_CONCURRENCY",
    # DAST authorization (FEAT-033) — active-attack scope is decided per
    # project, gating dast.scope.resolve_dast_target.
    "DAST_ENABLED",
    "DAST_SCOPE_ALLOWLIST",
)


class ProjectConfigError(ConfigError):
    """Unknown per-project key, or a value that fails Settings validation."""


def is_overridable(key: str) -> bool:
    return key in PER_PROJECT_KEYS


async def load_overrides(session: AsyncSession, project: str) -> dict[str, Any]:
    """Raw persisted overrides for one project (key -> value)."""
    rows = (
        await session.execute(
            select(ProjectConfigRow).where(ProjectConfigRow.project == project)
        )
    ).scalars().all()
    return {r.key: r.value for r in rows}


async def resolve_scan_config(
    session: AsyncSession, project: str
) -> dict[str, Any]:
    """Effective scan config for `project`: override if present else global.

    Returns every key in PER_PROJECT_KEYS with its effective (coerced) value,
    so callers get a complete, typed dict regardless of which keys the project
    actually overrode.
    """
    overrides = await load_overrides(session, project)
    out: dict[str, Any] = {}
    for key in PER_PROJECT_KEYS:
        if key in overrides:
            # Stored values are already coerced on write, but coerce again so
            # a hand-edited/stale row can't feed a bad type into the scan path.
            try:
                out[key] = _coerce(key, overrides[key])
                continue
            except ConfigError:
                logger.warning(
                    "project_config[%s]: bad stored value for %s, using global",
                    project, key,
                )
        out[key] = getattr(settings, key)
    return out


async def set_overrides(
    session: AsyncSession,
    project: str,
    updates: dict[str, Any],
    updated_by: str | None = None,
) -> None:
    """Validate + upsert a batch of per-project overrides (all-or-nothing)."""
    for key in updates:
        if not is_overridable(key):
            raise ProjectConfigError(
                f"key not overridable per-project: {key} "
                f"(allowed: {', '.join(PER_PROJECT_KEYS)})"
            )
    coerced = {key: _coerce(key, val) for key, val in updates.items()}

    now = datetime.now()  # naive local — matches every other table (asyncpg)
    for key, value in coerced.items():
        row = (
            await session.execute(
                select(ProjectConfigRow).where(
                    ProjectConfigRow.project == project,
                    ProjectConfigRow.key == key,
                )
            )
        ).scalar_one_or_none()
        if row is None:
            session.add(ProjectConfigRow(
                project=project, key=key, value=value,
                updated_at=now, updated_by=updated_by,
            ))
        else:
            row.value = value
            row.updated_at = now
            row.updated_by = updated_by
    await session.flush()


async def delete_override(
    session: AsyncSession, project: str, key: str
) -> bool:
    """Drop one override so the project falls back to the global value."""
    if not is_overridable(key):
        raise ProjectConfigError(f"key not overridable per-project: {key}")
    row = (
        await session.execute(
            select(ProjectConfigRow).where(
                ProjectConfigRow.project == project,
                ProjectConfigRow.key == key,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        return False
    await session.delete(row)
    await session.flush()
    return True


async def describe(session: AsyncSession, project: str) -> list[dict[str, Any]]:
    """GET payload: every per-project-overridable key with global default,
    this project's effective value, and whether it's overridden."""
    overrides = await load_overrides(session, project)
    effective = await resolve_scan_config(session, project)
    return [
        {
            "key": key,
            "global_default": getattr(settings, key),
            "value": effective[key],
            "is_overridden": key in overrides,
        }
        for key in PER_PROJECT_KEYS
    ]
