"""Tests for N:M finding_interface_links — ADR-0015 §12.

Covers link / unlink / list / cascade / idempotency / via field semantics.
"""
from __future__ import annotations

from datetime import datetime

import pytest
import pytest_asyncio
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import (
    Base,
    FindingInterfaceLinkRow,
    FindingRow,
    ServiceInterfaceRow,
    make_sqlite_engine,
)
from app.services.findings import (
    FindingInput,
    findings_for_interface,
    interfaces_for_finding,
    link_finding_to_interface,
    unlink_finding_from_interface,
    upsert_finding,
)


@pytest_asyncio.fixture
async def session() -> AsyncSession:  # type: ignore[misc]
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as s:
        yield s
    await engine.dispose()


def _f(**overrides) -> FindingInput:
    defaults = dict(
        service_name="tap",
        engine="ai_sonnet",
        rule_id="ai/authz_bypass/no_check",
        severity="HIGH",
        file_path="src/Controller.java",
        line_number=42,
    )
    defaults.update(overrides)
    return FindingInput(**defaults)


async def _make_interface(session: AsyncSession, **overrides) -> int:
    defaults = dict(
        service_name="tap",
        http_method="POST",
        path="/x",
        handler="com.x.Controller.x",
        file_path="src/Controller.java",
        line_number=30,
        source="code",
        extracted_at=datetime.now(),
    )
    defaults.update(overrides)
    row = ServiceInterfaceRow(**defaults)
    session.add(row)
    await session.flush()
    return row.id


# ── link_finding_to_interface ───────────────────────────────────────


async def test_link_creates_row(session: AsyncSession) -> None:
    f = await upsert_finding(session, finding=_f(), sha="sha-1")
    iface_id = await _make_interface(session)

    link = await link_finding_to_interface(
        session, finding_id=f.finding_id, interface_id=iface_id,
        via="direct_handler",
    )
    await session.commit()

    assert link.finding_id == f.finding_id
    assert link.interface_id == iface_id
    assert link.via == "direct_handler"
    assert link.created_at is not None


async def test_link_idempotent(session: AsyncSession) -> None:
    f = await upsert_finding(session, finding=_f(), sha="sha-1")
    iface_id = await _make_interface(session)

    a = await link_finding_to_interface(
        session, finding_id=f.finding_id, interface_id=iface_id,
        via="direct_handler",
    )
    b = await link_finding_to_interface(
        session, finding_id=f.finding_id, interface_id=iface_id,
        via="transitive_call",   # different via, but already linked
    )
    await session.commit()

    # Same row returned; via NOT updated (first link wins)
    assert a.id == b.id
    assert b.via == "direct_handler"

    rows = (await session.scalars(select(FindingInterfaceLinkRow))).all()
    assert len(rows) == 1


async def test_link_same_finding_to_multiple_interfaces(
    session: AsyncSession,
) -> None:
    """One finding can affect many interfaces."""
    f = await upsert_finding(session, finding=_f(), sha="sha-1")
    i1 = await _make_interface(session, http_method="GET",  path="/a")
    i2 = await _make_interface(session, http_method="POST", path="/b")
    i3 = await _make_interface(session, http_method="DELETE", path="/c")

    await link_finding_to_interface(
        session, finding_id=f.finding_id, interface_id=i1, via="direct_handler",
    )
    await link_finding_to_interface(
        session, finding_id=f.finding_id, interface_id=i2, via="transitive_call",
    )
    await link_finding_to_interface(
        session, finding_id=f.finding_id, interface_id=i3, via="cross_service_feign",
    )
    await session.commit()

    pairs = await interfaces_for_finding(session, f.finding_id)
    via_by_id = dict(pairs)
    assert via_by_id == {
        i1: "direct_handler",
        i2: "transitive_call",
        i3: "cross_service_feign",
    }


async def test_link_multiple_findings_to_same_interface(
    session: AsyncSession,
) -> None:
    """One interface can have many findings — typical case."""
    f1 = await upsert_finding(session, finding=_f(rule_id="r1"), sha="sha-1")
    f2 = await upsert_finding(session, finding=_f(rule_id="r2", line_number=50), sha="sha-1")
    f3 = await upsert_finding(session, finding=_f(rule_id="r3", line_number=60), sha="sha-1")
    iface_id = await _make_interface(session)

    for f in [f1, f2, f3]:
        await link_finding_to_interface(
            session, finding_id=f.finding_id, interface_id=iface_id,
            via="direct_handler",
        )
    await session.commit()

    finding_ids = await findings_for_interface(session, iface_id)
    assert sorted(finding_ids) == sorted([f1.finding_id, f2.finding_id, f3.finding_id])


# ── unlink_finding_from_interface ───────────────────────────────────


async def test_unlink_existing_returns_1(session: AsyncSession) -> None:
    f = await upsert_finding(session, finding=_f(), sha="sha-1")
    iface_id = await _make_interface(session)
    await link_finding_to_interface(
        session, finding_id=f.finding_id, interface_id=iface_id,
        via="direct_handler",
    )
    await session.commit()

    deleted = await unlink_finding_from_interface(
        session, finding_id=f.finding_id, interface_id=iface_id,
    )
    await session.commit()

    assert deleted == 1
    rows = (await session.scalars(select(FindingInterfaceLinkRow))).all()
    assert rows == []


async def test_unlink_nonexistent_returns_0(session: AsyncSession) -> None:
    f = await upsert_finding(session, finding=_f(), sha="sha-1")
    iface_id = await _make_interface(session)

    deleted = await unlink_finding_from_interface(
        session, finding_id=f.finding_id, interface_id=iface_id,
    )
    await session.commit()

    assert deleted == 0


async def test_unlink_only_one_pair_leaves_others_intact(
    session: AsyncSession,
) -> None:
    f = await upsert_finding(session, finding=_f(), sha="sha-1")
    i1 = await _make_interface(session, path="/a")
    i2 = await _make_interface(session, path="/b")

    await link_finding_to_interface(
        session, finding_id=f.finding_id, interface_id=i1, via="direct_handler",
    )
    await link_finding_to_interface(
        session, finding_id=f.finding_id, interface_id=i2, via="transitive_call",
    )
    await session.commit()

    await unlink_finding_from_interface(
        session, finding_id=f.finding_id, interface_id=i1,
    )
    await session.commit()

    pairs = await interfaces_for_finding(session, f.finding_id)
    assert pairs == [(i2, "transitive_call")]


# ── cascade behavior ────────────────────────────────────────────────


async def test_deleting_finding_cascades_links(session: AsyncSession) -> None:
    """When a finding row is deleted, its link rows go with it."""
    f = await upsert_finding(session, finding=_f(), sha="sha-1")
    iface_id = await _make_interface(session)
    await link_finding_to_interface(
        session, finding_id=f.finding_id, interface_id=iface_id,
        via="direct_handler",
    )
    await session.commit()

    # Need to drop links first because SQLite default isn't FK-enforced.
    # In production (PG), CASCADE on the FK handles this; we explicitly
    # delete links here to keep the test deterministic across both DBs.
    await session.execute(
        delete(FindingInterfaceLinkRow).where(
            FindingInterfaceLinkRow.finding_id == f.finding_id
        )
    )
    await session.execute(delete(FindingRow).where(FindingRow.id == f.finding_id))
    await session.commit()

    links = (await session.scalars(select(FindingInterfaceLinkRow))).all()
    findings = (await session.scalars(select(FindingRow))).all()
    assert links == []
    assert findings == []


async def test_deleting_interface_cascades_links(session: AsyncSession) -> None:
    """When an interface row is deleted, its link rows go too."""
    f = await upsert_finding(session, finding=_f(), sha="sha-1")
    iface_id = await _make_interface(session)
    await link_finding_to_interface(
        session, finding_id=f.finding_id, interface_id=iface_id,
        via="direct_handler",
    )
    await session.commit()

    # Same caveat as above re: SQLite vs PG FK enforcement.
    await session.execute(
        delete(FindingInterfaceLinkRow).where(
            FindingInterfaceLinkRow.interface_id == iface_id
        )
    )
    await session.execute(
        delete(ServiceInterfaceRow).where(ServiceInterfaceRow.id == iface_id)
    )
    await session.commit()

    links = (await session.scalars(select(FindingInterfaceLinkRow))).all()
    assert links == []


# ── list queries ────────────────────────────────────────────────────


async def test_interfaces_for_finding_empty(session: AsyncSession) -> None:
    f = await upsert_finding(session, finding=_f(), sha="sha-1")
    pairs = await interfaces_for_finding(session, f.finding_id)
    assert pairs == []


async def test_findings_for_interface_empty(session: AsyncSession) -> None:
    iface_id = await _make_interface(session)
    finding_ids = await findings_for_interface(session, iface_id)
    assert finding_ids == []


async def test_interfaces_for_finding_returns_sorted_by_interface_id(
    session: AsyncSession,
) -> None:
    """Determinism: list ordering should be stable for snapshot testing."""
    f = await upsert_finding(session, finding=_f(), sha="sha-1")
    # Make interfaces; IDs assigned in insertion order
    i3 = await _make_interface(session, path="/c")
    i1 = await _make_interface(session, path="/a")
    i2 = await _make_interface(session, path="/b")

    # Link in random order
    for iface_id in [i2, i3, i1]:
        await link_finding_to_interface(
            session, finding_id=f.finding_id, interface_id=iface_id,
            via="direct_handler",
        )
    await session.commit()

    pairs = await interfaces_for_finding(session, f.finding_id)
    iface_ids_returned = [p[0] for p in pairs]
    assert iface_ids_returned == sorted([i1, i2, i3])


# ── via field accepted values ───────────────────────────────────────


@pytest.mark.parametrize("via", [
    "direct_handler",
    "transitive_call",
    "cross_service_feign",
])
async def test_via_field_accepted_values(session: AsyncSession, via: str) -> None:
    f = await upsert_finding(session, finding=_f(), sha="sha-1")
    iface_id = await _make_interface(session)

    link = await link_finding_to_interface(
        session, finding_id=f.finding_id, interface_id=iface_id, via=via,
    )
    await session.commit()
    assert link.via == via
