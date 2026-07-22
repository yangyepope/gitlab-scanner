"""Cross-service link computation — derives cross_service_links.

`service_outbound_calls` records where a service calls out; `service_interfaces`
records what each service exposes. This module joins the two into the edges
the system profile's "架构流程 · 跨服务调用" view reads:

    outbound_call (in service A)  ──match──▶  interface (in service B)

Matching per outbound call:
  1. Resolve the target SERVICE from the call's target_host:
       - Feign calls: target_host IS the Spring Cloud service id → the
         service_name directly.
       - Raw HTTP: host is matched against known service names, then against
         each service's internal_url host.
  2. Resolve the target INTERFACE in that service by (http_method, path),
     allowing template-normalised path equality (`/tenant/123` ≈
     `/tenant/{id}`) and treating a method-less interface (ANY) as a wildcard.
     Failing an exact structural match, tolerate an added/removed version
     segment (`/api/auth/validate` ≈ `/api/v1/auth/validate`) at `low`
     confidence — callers often omit the `/v1` a provider's controller adds.

This is a whole-PROJECT recompute (idempotent, replace-all), run on every
service scan so an edge A→B lights up as soon as BOTH ends have been scanned
— regardless of scan order. Unmatched outbound calls simply produce no link
(the call site still shows under `outbound`; only the resolved edge is here).
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlparse

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    CrossServiceLinkRow,
    ServiceInterfaceRow,
    ServiceOutboundCallRow,
    ServiceRecordRow,
)

logger = logging.getLogger(__name__)

_ANY_METHOD = "ANY"
# Path segments that are effectively parameters — normalised to "*" so a
# concrete call path matches a templated interface path.
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


@dataclass
class CrossLinkReport:
    project: str
    outbound_total: int = 0
    linked: int = 0


async def compute_cross_links(
    session: AsyncSession, *, project: str,
) -> CrossLinkReport:
    """Recompute all cross_service_links for one project. Idempotent."""
    report = CrossLinkReport(project=project)

    outbound = list((await session.scalars(
        select(ServiceOutboundCallRow).where(
            ServiceOutboundCallRow.project == project,
        )
    )).all())
    report.outbound_total = len(outbound)

    interfaces = list((await session.scalars(
        select(ServiceInterfaceRow).where(
            ServiceInterfaceRow.project == project,
        )
    )).all())
    records = list((await session.scalars(
        select(ServiceRecordRow).where(ServiceRecordRow.project == project)
    )).all())

    # Replace-all: drop existing links for this project's outbound calls.
    outbound_ids = [o.id for o in outbound]
    if outbound_ids:
        await session.execute(
            delete(CrossServiceLinkRow).where(
                CrossServiceLinkRow.outbound_call_id.in_(outbound_ids)
            )
        )

    host_to_service = _build_host_map(interfaces, records)
    ifaces_by_service = _index_interfaces(interfaces)

    now = datetime.now()
    for call in outbound:
        target_service = _resolve_service(call, host_to_service)
        if target_service is None or not call.target_path:
            continue
        match = _match_interface(
            ifaces_by_service.get(target_service, []),
            method=call.http_method,
            path=call.target_path,
        )
        if match is None:
            continue
        iface, confidence = match
        session.add(CrossServiceLinkRow(
            outbound_call_id=call.id,
            target_interface_id=iface.id,
            confidence=confidence,
            computed_at=now,
        ))
        report.linked += 1

    await session.flush()
    return report


# ── resolution helpers ───────────────────────────────────────────────


def _build_host_map(
    interfaces: list[ServiceInterfaceRow],
    records: list[ServiceRecordRow],
) -> dict[str, str]:
    """host/logical-id → service_name. Keys:
      - every known service name (identity),
      - each service's internal_url host,
      - each service's spring.application.name (`app_name`) — bridges the
        gap where a Feign target id / repo name differ (audit → audit-investigation).
    """
    host_map: dict[str, str] = {}
    for i in interfaces:
        host_map[i.service_name] = i.service_name
    for r in records:
        host_map.setdefault(r.name, r.name)
        if r.internal_url:
            host = urlparse(r.internal_url).hostname
            if host:
                host_map[host] = r.name
        if r.app_name:
            host_map.setdefault(r.app_name, r.name)
    return host_map


def _resolve_service(
    call: ServiceOutboundCallRow, host_map: dict[str, str],
) -> str | None:
    """Resolve an outbound call's target service by multiple signals:
      1. `target_host` (Feign value/name, or raw-HTTP host) matched directly.
      2. failing that, dotted segments mined from a `${...}` placeholder in
         `raw_url` (e.g. `${service.url.mdm}` → 'mdm', `${parafga.audit.
         service-url}` → 'audit'). The caller's own name is excluded so a
         property namespaced under the caller (`parafga.audit....`) doesn't
         resolve to the caller itself.
    """
    if call.target_host and call.target_host in host_map:
        return host_map[call.target_host]
    for seg in _placeholder_ids(call.raw_url):
        if seg == call.service_name:
            continue
        if seg in host_map:
            return host_map[seg]
    return None


_PLACEHOLDER_RE = re.compile(r"\$\{([^}]*)\}")


def _placeholder_ids(raw_url: str | None) -> list[str]:
    """Candidate service ids from a URL's `${...}` placeholders.

    `${service.url.mdm:http://...}` → ['service', 'url', 'mdm']
    `${parafga.audit.service-url}`  → ['parafga', 'audit', 'service-url']
    Order preserved; the resolver tries each against the host map.
    """
    ids: list[str] = []
    for raw in raw_url and _PLACEHOLDER_RE.findall(raw_url) or []:
        key = raw.split(":", 1)[0]  # drop the `:default` suffix
        ids.extend(seg for seg in key.split(".") if seg)
    return ids


def _index_interfaces(
    interfaces: list[ServiceInterfaceRow],
) -> dict[str, list[ServiceInterfaceRow]]:
    by_service: dict[str, list[ServiceInterfaceRow]] = {}
    for i in interfaces:
        by_service.setdefault(i.service_name, []).append(i)
    return by_service


def _match_interface(
    candidates: list[ServiceInterfaceRow],
    *,
    method: str | None,
    path: str,
) -> tuple[ServiceInterfaceRow, str] | None:
    """Best interface match → (row, confidence). Exact path+method beats a
    template/ANY match. If no structural match exists, fall back to tolerating
    an added/removed version segment (`/api/auth/validate` ≈
    `/api/v1/auth/validate`) — weakest signal, always `low`. None if nothing
    matches."""
    call_key = _path_key(path)
    call_method = (method or _ANY_METHOD).upper()

    best: tuple[ServiceInterfaceRow, str] | None = None
    for iface in candidates:
        if _path_key(iface.path or "") != call_key:
            continue
        iface_method = (iface.http_method or _ANY_METHOD).upper()
        method_exact = iface_method == call_method
        method_ok = method_exact or _ANY_METHOD in (iface_method, call_method)
        if not method_ok:
            continue
        # Exact path text + exact method → strongest.
        exact = method_exact and (iface.path or "") == path
        confidence = "high" if exact else "medium" if method_exact else "low"
        if best is None or _rank(confidence) > _rank(best[1]):
            best = (iface, confidence)
    if best is not None:
        return best

    # Fallback: caller and provider paths often differ by a version segment
    # only (Feign declares `/api/auth/validate`, provider serves `/api/v1/
    # auth/validate`). Tolerate an added/removed `v\d+` segment. Skip when both
    # sides carry *conflicting* versions (v1 vs v2 = genuinely different APIs).
    # Always `low` — a fuzzy match operators should eyeball.
    call_stripped = _strip_version(call_key)
    call_vers = _versions(call_key)
    fallback: tuple[ServiceInterfaceRow, str] | None = None
    for iface in candidates:
        ikey = _path_key(iface.path or "")
        if _strip_version(ikey) != call_stripped:
            continue
        ivers = _versions(ikey)
        if call_vers and ivers and call_vers.isdisjoint(ivers):
            continue
        iface_method = (iface.http_method or _ANY_METHOD).upper()
        method_exact = iface_method == call_method
        if not (method_exact or _ANY_METHOD in (iface_method, call_method)):
            continue
        if method_exact:
            return (iface, "low")
        fallback = fallback or (iface, "low")
    return fallback


_VERSION_RE = re.compile(r"^v\d+$", re.IGNORECASE)


def _strip_version(key: tuple[str, ...]) -> tuple[str, ...]:
    """Drop `v\\d+` version segments so `/api/v1/x` and `/api/x` compare equal."""
    return tuple(s for s in key if not _VERSION_RE.match(s))


def _versions(key: tuple[str, ...]) -> set[str]:
    """The `v\\d+` version tokens present in a path key (lower-cased)."""
    return {s.lower() for s in key if _VERSION_RE.match(s)}


def _rank(confidence: str) -> int:
    return {"high": 3, "medium": 2, "low": 1}.get(confidence, 0)


def _path_key(path: str) -> tuple[str, ...]:
    """Normalise a path to a comparable key: parameter-ish segments → '*'."""
    segments = [s for s in path.strip("/").split("/") if s]
    return tuple(_norm_segment(s) for s in segments)


def _norm_segment(seg: str) -> str:
    if seg.startswith("{") and seg.endswith("}"):
        return "*"
    if seg.startswith(":"):
        return "*"
    if seg.isdigit():
        return "*"
    if _UUID_RE.match(seg):
        return "*"
    return seg


# ── spring.application.name detection (for the app_name alias) ─────────

_APP_NAME_YAML_RE = re.compile(
    r"application:\s*(?:#[^\n]*)?\n(?:\s*#[^\n]*\n)*\s*name:\s*([A-Za-z0-9_.-]+)",
)
_APP_NAME_PROP_RE = re.compile(
    r"^\s*spring\.application\.name\s*[=:]\s*([A-Za-z0-9_.-]+)", re.MULTILINE
)
_APP_NAME_DIRS = ("target", "build", "out", "bin", ".git", "node_modules", ".gradle")


def detect_app_name(code_root) -> str | None:
    """Best-effort spring.application.name from a service's config files.

    Reads application*.yml / application*.yaml / bootstrap*.yml / *.properties
    under src/main/resources; returns the first declared name. None if absent
    (non-Spring service, or name set only via env/${...}). Never raises.
    """
    from pathlib import Path

    root = Path(code_root)
    patterns = (
        "**/src/main/resources/**/application*.yml",
        "**/src/main/resources/**/application*.yaml",
        "**/src/main/resources/**/bootstrap*.yml",
        "**/src/main/resources/**/application*.properties",
        "**/src/main/resources/**/bootstrap*.properties",
    )
    for pat in patterns:
        for cfg in root.glob(pat):
            if any(part in _APP_NAME_DIRS for part in cfg.parts):
                continue
            try:
                text = cfg.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            m = _APP_NAME_PROP_RE.search(text) or _APP_NAME_YAML_RE.search(text)
            if m:
                name = m.group(1).strip()
                if name and "${" not in name:
                    return name
    return None
