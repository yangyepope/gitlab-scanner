"""DAST authorization gate (FEAT-033 / DISC-005 线二).

The single entry point every active DAST engine (nuclei/ZAP/sqlmap/...) must
call before touching a target. Active DAST sends real attack payloads, so
authorization is fail-closed and decided here — not scattered across engines.

A target is in scope only when ALL three hold:
  1. DAST is enabled for the project (per-project `DAST_ENABLED`, default off);
  2. the service has a `dast_target_url` (the reachable base URL);
  3. that URL's host matches the project's `DAST_SCOPE_ALLOWLIST`.

`resolve_dast_target` returns a `DastScopeDecision` carrying the reason for a
refusal so callers record a *distinguishable* skip (FIX-007: never a silent
gap — "not authorized" must be tellable from "scanned, found nothing").
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ServiceRecordRow
from app.services.project_config_store import resolve_scan_config

# Refusal reasons — stable strings for logging / skip messages.
REASON_OK = "ok"
REASON_PROJECT_DISABLED = "project_disabled"
REASON_SERVICE_NOT_FOUND = "service_not_found"
REASON_NO_TARGET_URL = "no_target_url"
REASON_BAD_TARGET_URL = "bad_target_url"
REASON_HOST_NOT_ALLOWED = "host_not_allowed"


@dataclass(frozen=True)
class DastScopeDecision:
    """Outcome of the scope gate for one (project, service)."""

    allowed: bool
    base_url: str | None
    reason: str

    @property
    def skip_message(self) -> str:
        """Human-readable line for a skipped DAST engine run."""
        return f"DAST target not in scope: {self.reason}"


def host_in_allowlist(host: str | None, allowlist: list[str]) -> bool:
    """True if `host` matches an allowlist entry.

    Entries are either an exact host (`staging.acme.internal`) or a single
    leading-wildcard suffix (`*.staging.acme.internal`, matching any
    subdomain but NOT the apex — add the apex explicitly if wanted).
    Matching is case-insensitive. Empty list → never matches (fail-closed).
    """
    if not host:
        return False
    h = host.strip().lower()
    for raw in allowlist:
        entry = (raw or "").strip().lower()
        if not entry:
            continue
        if entry.startswith("*."):
            if h.endswith(entry[1:]):   # entry[1:] == ".staging.acme.internal"
                return True
        elif h == entry:
            return True
    return False


async def resolve_dast_target(
    session: AsyncSession, *, project: str, service_name: str,
) -> DastScopeDecision:
    """Resolve the authorized DAST base URL for a service, or refuse.

    Fail-closed: any missing precondition returns allowed=False with a
    specific reason. Only an enabled project + a target URL whose host is
    allowlisted yields allowed=True.
    """
    cfg = await resolve_scan_config(session, project)
    if not cfg.get("DAST_ENABLED"):
        return DastScopeDecision(False, None, REASON_PROJECT_DISABLED)

    row = (
        await session.execute(
            select(ServiceRecordRow).where(
                ServiceRecordRow.project == project,
                ServiceRecordRow.name == service_name,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        return DastScopeDecision(False, None, REASON_SERVICE_NOT_FOUND)

    url = (row.dast_target_url or "").strip()
    if not url:
        return DastScopeDecision(False, None, REASON_NO_TARGET_URL)

    host = urlparse(url).hostname
    if not host:
        return DastScopeDecision(False, None, REASON_BAD_TARGET_URL)

    if not host_in_allowlist(host, list(cfg.get("DAST_SCOPE_ALLOWLIST") or [])):
        return DastScopeDecision(False, None, REASON_HOST_NOT_ALLOWED)

    return DastScopeDecision(True, url, REASON_OK)
