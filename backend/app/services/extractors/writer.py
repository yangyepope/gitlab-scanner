"""DB writer for extractor output — Step 3 / 4A persistence.

Two upsert functions handle the two extractor output types:

  - `upsert_interfaces()`: ExtractedInterface → service_interfaces row.
    Preserves AI-enriched fields (business_summary / sensitivity /
    op_type / risk_level) across re-extractions. Stale endpoints (gone
    from source) are deleted.

  - `upsert_feign_interfaces()`: ExtractedFeignInterface →
    service_feign_interfaces + service_feign_methods. Method rows are
    replace-all per interface (no AI-enriched fields to preserve).
    Stale interfaces are deleted (CASCADE removes their methods).

Both functions are idempotent and run inside the caller's session — no
implicit commits; the orchestrator decides transaction boundaries.

Design notes:
  - Interfaces are "current snapshot" (not SHA-versioned), matching the
    existing UNIQUE constraint (service_name, http_method, path).
  - `source_sha` is stored for traceability but isn't part of identity.
  - Stale-delete is scoped to one (service_name) per call — a service
    can't accidentally clobber another service's rows.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import and_, delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    ServiceFeignInterfaceRow,
    ServiceFeignMethodRow,
    ServiceInterfaceRow,
)

from .base import ExtractedFeignInterface, ExtractedInterface

logger = logging.getLogger(__name__)


# ── Service interfaces (inbound endpoints) ───────────────────────────


@dataclass
class InterfaceWriteReport:
    service_name: str
    sha: str | None
    inserted: int = 0
    updated: int = 0
    deleted_stale: int = 0

    @property
    def total_seen(self) -> int:
        return self.inserted + self.updated


async def upsert_interfaces(
    session: AsyncSession,
    *,
    service_name: str,
    sha: str | None,
    interfaces: list[ExtractedInterface],
) -> InterfaceWriteReport:
    """Upsert a fresh batch of interfaces for one service.

    Each `ExtractedInterface` maps to one row in `service_interfaces`,
    keyed by (service_name, http_method, path). Existing rows are
    updated in place — preserving the AI-enriched fields
    (business_summary, sensitivity, op_type, risk_level). Endpoints
    not seen in this batch are deleted (assumed removed from source).
    """
    report = InterfaceWriteReport(service_name=service_name, sha=sha)
    now = datetime.now()
    kept_ids: list[int] = []

    for iface in interfaces:
        handler = _format_handler(iface)

        stmt = select(ServiceInterfaceRow).where(
            and_(
                ServiceInterfaceRow.service_name == service_name,
                ServiceInterfaceRow.http_method == iface.http_method,
                ServiceInterfaceRow.path == iface.path,
            )
        )
        existing = (await session.scalars(stmt)).first()

        if existing is None:
            row = ServiceInterfaceRow(
                service_name=service_name,
                http_method=iface.http_method,
                path=iface.path,
                handler=handler,
                file_path=iface.file_path,
                line_number=iface.line_number,
                description=iface.description,
                source="code",
                extraction_source=getattr(iface, "extraction_source", "regex"),
                extracted_at=now,
                source_sha=sha,
            )
            session.add(row)
            await session.flush()    # populate row.id for stale-delete tracking
            kept_ids.append(row.id)
            report.inserted += 1
            continue

        # Update only the source-extracted fields; leave AI-enriched alone.
        existing.handler = handler
        existing.file_path = iface.file_path
        existing.line_number = iface.line_number
        existing.description = iface.description
        existing.source = "code"
        existing.extraction_source = getattr(iface, "extraction_source", "regex")
        existing.extracted_at = now
        existing.source_sha = sha
        kept_ids.append(existing.id)
        report.updated += 1

    # Delete rows for this service that weren't seen in this batch.
    if kept_ids:
        del_stmt = delete(ServiceInterfaceRow).where(
            and_(
                ServiceInterfaceRow.service_name == service_name,
                ServiceInterfaceRow.id.notin_(kept_ids),
            )
        )
    else:
        # No interfaces this round — delete everything for the service.
        del_stmt = delete(ServiceInterfaceRow).where(
            ServiceInterfaceRow.service_name == service_name
        )
    result = await session.execute(del_stmt)
    report.deleted_stale = result.rowcount or 0

    await session.flush()
    return report


def _format_handler(iface: ExtractedInterface) -> str | None:
    """Join handler_class + handler_method → 'com.x.Foo.bar' for storage."""
    if iface.handler_class and iface.handler_method:
        return f"{iface.handler_class}.{iface.handler_method}"
    return iface.handler_class or iface.handler_method


# ── Feign interfaces (outbound API contracts) ────────────────────────


@dataclass
class FeignWriteReport:
    service_name: str
    sha: str | None
    interfaces_inserted: int = 0
    interfaces_updated: int = 0
    interfaces_deleted_stale: int = 0
    methods_written: int = 0


async def upsert_feign_interfaces(
    session: AsyncSession,
    *,
    service_name: str,
    sha: str | None,
    feign_interfaces: list[ExtractedFeignInterface],
) -> FeignWriteReport:
    """Upsert a fresh batch of @FeignClient interfaces + their methods.

    Interface rows are keyed by (service_name, interface_fqn). Methods
    are replace-all per interface (no enriched fields to preserve).
    """
    report = FeignWriteReport(service_name=service_name, sha=sha)
    now = datetime.now()
    kept_iface_ids: list[int] = []

    for ext in feign_interfaces:
        stmt = select(ServiceFeignInterfaceRow).where(
            and_(
                ServiceFeignInterfaceRow.service_name == service_name,
                ServiceFeignInterfaceRow.interface_fqn == ext.interface_fqn,
            )
        )
        existing = (await session.scalars(stmt)).first()

        if existing is None:
            row = ServiceFeignInterfaceRow(
                service_name=service_name,
                interface_fqn=ext.interface_fqn,
                target_service=ext.target_service,
                base_url=ext.base_url,
                resolution=ext.resolution,
                description=ext.description,
                file_path=ext.file_path,
                line_number=ext.line_number,
                extracted_at=now,
                source_sha=sha,
            )
            session.add(row)
            await session.flush()
            iface_id = row.id
            report.interfaces_inserted += 1
        else:
            existing.target_service = ext.target_service
            existing.base_url = ext.base_url
            existing.resolution = ext.resolution
            existing.description = ext.description
            existing.file_path = ext.file_path
            existing.line_number = ext.line_number
            existing.extracted_at = now
            existing.source_sha = sha
            iface_id = existing.id
            report.interfaces_updated += 1

            # Method replacement: wipe and re-insert.
            await session.execute(
                delete(ServiceFeignMethodRow).where(
                    ServiceFeignMethodRow.interface_id == iface_id
                )
            )

        kept_iface_ids.append(iface_id)

        # Insert this interface's methods fresh.
        for m in ext.methods:
            session.add(ServiceFeignMethodRow(
                interface_id=iface_id,
                http_method=m.http_method,
                path=m.path,
                handler_method=m.handler_method,
                line_number=m.line_number,
                description=m.description,
            ))
            report.methods_written += 1

    # Delete stale interfaces. Explicitly drop their methods first since
    # SQLite (used by tests) doesn't enforce FK CASCADE by default — keeps
    # behavior identical across SQLite and Postgres.
    stale_ids_stmt = select(ServiceFeignInterfaceRow.id).where(
        ServiceFeignInterfaceRow.service_name == service_name
    )
    if kept_iface_ids:
        stale_ids_stmt = stale_ids_stmt.where(
            ServiceFeignInterfaceRow.id.notin_(kept_iface_ids)
        )
    stale_ids = (await session.scalars(stale_ids_stmt)).all()

    if stale_ids:
        await session.execute(
            delete(ServiceFeignMethodRow).where(
                ServiceFeignMethodRow.interface_id.in_(stale_ids)
            )
        )
        result = await session.execute(
            delete(ServiceFeignInterfaceRow).where(
                ServiceFeignInterfaceRow.id.in_(stale_ids)
            )
        )
        report.interfaces_deleted_stale = result.rowcount or 0

    await session.flush()
    return report
