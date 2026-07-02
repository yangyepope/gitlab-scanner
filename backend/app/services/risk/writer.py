"""Write risk classifications back to ServiceInterfaceRow.

This is the ONLY place that writes the four enriched columns
(business_summary / sensitivity / op_type / risk_level). The extractor
writer (`extractors/writer.py`) deliberately never touches them, so this
phase's output survives re-extraction.

No insert, no delete — the interface rows already exist from extraction;
we only update them by id. Idempotent.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ServiceInterfaceRow
from app.services.risk.classifier import RiskClassification

logger = logging.getLogger(__name__)


@dataclass
class RiskWriteReport:
    updated: int = 0
    missing: int = 0   # interface_id no longer in DB (deleted mid-scan)


async def write_risk_classification(
    session: AsyncSession,
    *,
    interface_id: int,
    result: RiskClassification,
) -> bool:
    """Update one interface's four enriched columns. Returns False if the
    row no longer exists. Caller controls the transaction/commit."""
    row = await session.get(ServiceInterfaceRow, interface_id)
    if row is None:
        return False
    row.risk_level = result.risk_level
    row.sensitivity = result.sensitivity
    row.op_type = result.op_type
    # Only overwrite business_summary when the classifier produced one —
    # never blank out an existing summary with "".
    if result.business_summary:
        row.business_summary = result.business_summary
    await session.flush()
    return True
