"""L2 containment attribution — map finding (file, line) → interface row.

See discussion in ADR-0005 (scan-by-API-interface). Phase 1 implements
the simplest workable heuristic:

  For each finding, find the (file, line) that contains it. If the file
  has known interfaces (controllers etc), the finding's interface_id is
  the deepest method whose `line_number` ≤ finding.line < next interface's
  `line_number`.

  Findings outside any interface's range (shared util / service / repo
  code) are attributed to `None` — they still have `service_name` and
  appear in reports, just without an interface link.

Phase 2 will likely add L3 call-chain attribution (one finding → many
interfaces that transitively reach it).
"""
from __future__ import annotations

import logging
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ServiceInterfaceRow
from .writer import FindingInput

logger = logging.getLogger(__name__)


# A simple lookup table: file_path → sorted list of (line_number, interface_id).
# `interface_id` is None means the interface row exists but has no line_number.
InterfaceIndex = dict[str, list[tuple[int, int]]]


async def build_interface_index(
    session: AsyncSession, service_name: str
) -> InterfaceIndex:
    """Pull all interfaces for `service_name` and group by file_path.

    Within each file, sort by `line_number` ascending so the attribution
    function can find the deepest containing method via simple range checks.
    Interfaces with NULL line_number or NULL file_path are dropped — they
    can't participate in containment attribution.
    """
    rows = (await session.scalars(
        select(ServiceInterfaceRow)
        .where(ServiceInterfaceRow.service_name == service_name)
    )).all()

    by_file: dict[str, list[tuple[int, int]]] = {}
    for r in rows:
        if r.file_path is None or r.line_number is None:
            continue
        by_file.setdefault(r.file_path, []).append((r.line_number, r.id))

    for file_path in by_file:
        by_file[file_path].sort(key=lambda t: t[0])

    return by_file


def attribute(
    finding: FindingInput, index: InterfaceIndex
) -> int | None:
    """Return the interface_id whose method body contains the finding, or
    None if no interface in the file contains it.

    The algorithm walks the file's sorted interface list once. For each
    interface i, its body is the half-open range
        [interfaces[i].line_number, interfaces[i+1].line_number)
    and the last interface's body extends to +∞.

    Findings on lines BEFORE the first interface (class header, imports,
    static fields) → None (not in any handler).
    """
    if finding.file_path is None or finding.line_number is None:
        return None

    ifaces = index.get(finding.file_path)
    if not ifaces:
        return None

    finding_line = finding.line_number
    for i, (lower, iface_id) in enumerate(ifaces):
        upper = ifaces[i + 1][0] if i + 1 < len(ifaces) else None
        if finding_line < lower:
            # We're past where any interface could contain this finding.
            return None
        if upper is None or finding_line < upper:
            return iface_id
    return None


def attribute_all(
    findings: Iterable[FindingInput], index: InterfaceIndex
) -> list[tuple[FindingInput, int | None]]:
    """Convenience: attribute a whole batch in one go."""
    return [(f, attribute(f, index)) for f in findings]
