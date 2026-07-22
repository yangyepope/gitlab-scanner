"""System-level aggregates (暴露面 / 风险 / 技术流程) — reference-not-copy."""
from __future__ import annotations

from datetime import datetime

import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import Base, make_sqlite_engine
from app.db.models import (
    FindingRow,
    ServiceInterfaceRow,
    ServiceOutboundCallRow,
)
from app.services.profiling import aggregate


@pytest_asyncio.fixture
async def session() -> AsyncSession:  # type: ignore[misc]
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as s:
        yield s
    await engine.dispose()


async def _seed(session: AsyncSession) -> tuple[int, int]:
    now = datetime.now()
    pay = ServiceInterfaceRow(
        service_name="svc", project="default", http_method="POST",
        path="/api/pay", handler="x.Pay.charge", risk_level="P0",
        sensitivity="financial", op_type="write", extracted_at=now,
    )
    items = ServiceInterfaceRow(
        service_name="svc", project="default", http_method="GET",
        path="/api/items", handler="x.Item.list", risk_level="P2",
        sensitivity="public", op_type="read", extracted_at=now,
    )
    session.add_all([pay, items])
    session.add(ServiceOutboundCallRow(
        service_name="svc", project="default", target_host="authz-svc",
        target_path="/verify", http_method="POST", resolution="literal",
        extracted_at=now,
    ))
    session.add_all([
        FindingRow(
            dedup_key="svc-a", service_name="svc", project="default",
            engine="ai_sonnet", rule_id="r1", severity="CRITICAL",
            cwe_id="CWE-89", first_seen_at=now, last_seen_at=now, status="open",
        ),
        FindingRow(
            dedup_key="svc-b", service_name="svc", project="default",
            engine="semgrep", rule_id="r2", severity="LOW",
            cwe_id="CWE-89", first_seen_at=now, last_seen_at=now, status="open",
        ),
        FindingRow(
            dedup_key="svc-c", service_name="svc", project="default",
            engine="semgrep", rule_id="r3", severity="HIGH",
            first_seen_at=now, last_seen_at=now, status="closed",
        ),
    ])
    await session.commit()
    return pay.id, items.id


async def test_surface_counts_and_references(session: AsyncSession) -> None:
    pay_id, _ = await _seed(session)
    surface = await aggregate.aggregate_surface(
        session, service_name="svc", project="default",
    )
    assert surface["total_endpoints"] == 2
    assert surface["by_risk"] == {"P0": 1, "P2": 1}
    assert surface["by_method"] == {"POST": 1, "GET": 1}
    # financial endpoint referenced by id — not copied.
    assert surface["sensitive_interface_ids"] == [pay_id]
    assert surface["outbound_count"] == 1


async def test_risk_aggregate_open_only(session: AsyncSession) -> None:
    await _seed(session)
    risk = await aggregate.aggregate_risk(
        session, service_name="svc", project="default",
    )
    # closed finding excluded; 2 open (CRITICAL + LOW)
    assert risk["open_total"] == 2
    assert risk["open_by_severity"] == {"CRITICAL": 1, "LOW": 1}
    assert "CWE-89" in risk["themes"]
    assert len(risk["top_finding_ids"]) == 2


async def test_flow_topology(session: AsyncSession) -> None:
    await _seed(session)
    flow = await aggregate.aggregate_flow(
        session, service_name="svc", project="default",
    )
    assert len(flow["outbound"]) == 1
    assert flow["outbound"][0]["host"] == "authz-svc"
    assert flow["key_flows"] == []  # filled by AI later


async def test_recon_entry_points_boundaries_injection(
    session: AsyncSession,
) -> None:
    pay_id, _ = await _seed(session)
    recon = await aggregate.aggregate_recon(
        session, service_name="svc", project="default",
    )
    # P0 pay endpoint is the top entry point (P0 before P1, references id).
    assert recon["entry_points"][0]["interface_id"] == pay_id
    assert recon["entry_points"][0]["risk"] == "P0"
    # authz-svc is a trust boundary (outbound http).
    assert any(b["name"] == "authz-svc" for b in recon["trust_boundaries"])
    # the open CWE-89 finding is an injection candidate; the closed one excluded.
    inj = recon["injection_candidates"]
    assert len(inj) == 1
    assert inj[0]["cwe"] == "CWE-89"
    assert inj[0]["label"] == "SQL 注入"
    assert inj[0]["count"] == 2  # two OPEN CWE-89 findings (closed one excluded)
    # honesty: reachability/auth explicitly flagged as not code-derivable.
    assert recon["not_derivable_from_code"]
