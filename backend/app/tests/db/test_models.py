"""Tests for DB schema + basic CRUD against in-memory SQLite."""
from __future__ import annotations

from datetime import datetime

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
)

from app.db import (
    Base,
    CrossServiceLinkRow,
    ServiceInterfaceRow,
    ServiceOutboundCallRow,
    make_sqlite_engine,
)


@pytest_asyncio.fixture
async def session() -> AsyncSession:  # type: ignore[misc]
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as session:
        yield session
    await engine.dispose()


async def test_can_insert_and_query_service_interface(session: AsyncSession) -> None:
    iface = ServiceInterfaceRow(
        service_name="sts",
        http_method="POST",
        path="/api/login",
        handler="com.aigs.sts.LoginController.login",
        file_path="src/main/java/LoginController.java",
        line_number=42,
        source="code",
        extracted_at=datetime.now(),
        source_sha="abc123",
    )
    session.add(iface)
    await session.commit()

    result = await session.execute(
        select(ServiceInterfaceRow).where(ServiceInterfaceRow.service_name == "sts")
    )
    rows = result.scalars().all()
    assert len(rows) == 1
    assert rows[0].path == "/api/login"
    assert rows[0].handler == "com.aigs.sts.LoginController.login"


async def test_unique_constraint_prevents_duplicate_endpoint(session: AsyncSession) -> None:
    """Same (service, method, path) should fail to insert twice."""
    a = ServiceInterfaceRow(
        service_name="sts", http_method="GET", path="/users",
        source="code", extracted_at=datetime.now(),
    )
    session.add(a)
    await session.commit()

    b = ServiceInterfaceRow(
        service_name="sts", http_method="GET", path="/users",
        source="code", extracted_at=datetime.now(),
    )
    session.add(b)
    with pytest.raises(Exception):  # IntegrityError
        await session.commit()


async def test_different_services_can_have_same_path(session: AsyncSession) -> None:
    """Two different services can both expose POST /login."""
    session.add(ServiceInterfaceRow(
        service_name="sts", http_method="POST", path="/login",
        source="code", extracted_at=datetime.now(),
    ))
    session.add(ServiceInterfaceRow(
        service_name="authz", http_method="POST", path="/login",
        source="code", extracted_at=datetime.now(),
    ))
    await session.commit()

    result = await session.execute(select(ServiceInterfaceRow))
    assert len(result.scalars().all()) == 2


async def test_outbound_call_insert_and_query(session: AsyncSession) -> None:
    call = ServiceOutboundCallRow(
        service_name="sts",
        file_path="src/main/java/AuthChecker.java",
        line_number=42,
        caller_method="AuthChecker.check",
        raw_url="http://authz-svc/check",
        target_host="authz-svc",
        target_path="/check",
        http_method="POST",
        resolution="literal",
        confidence="high",
        extracted_at=datetime.now(),
        source_sha="abc123",
    )
    session.add(call)
    await session.commit()

    result = await session.execute(
        select(ServiceOutboundCallRow).where(
            ServiceOutboundCallRow.target_host == "authz-svc"
        )
    )
    rows = result.scalars().all()
    assert len(rows) == 1
    assert rows[0].caller_method == "AuthChecker.check"


async def test_cross_service_link_references_interface_and_call(
    session: AsyncSession,
) -> None:
    iface = ServiceInterfaceRow(
        service_name="authz", http_method="POST", path="/check",
        source="code", extracted_at=datetime.now(),
    )
    call = ServiceOutboundCallRow(
        service_name="sts",
        raw_url="http://authz-svc/check",
        target_host="authz-svc",
        target_path="/check",
        http_method="POST",
        resolution="literal",
        confidence="high",
        extracted_at=datetime.now(),
    )
    session.add_all([iface, call])
    await session.flush()  # populate IDs

    link = CrossServiceLinkRow(
        outbound_call_id=call.id,
        target_interface_id=iface.id,
        confidence="high",
        computed_at=datetime.now(),
    )
    session.add(link)
    await session.commit()

    result = await session.execute(select(CrossServiceLinkRow))
    rows = result.scalars().all()
    assert len(rows) == 1
    assert rows[0].outbound_call_id == call.id
    assert rows[0].target_interface_id == iface.id


async def test_interface_business_profile_starts_null(session: AsyncSession) -> None:
    """The AI-learning fields are optional and start NULL."""
    iface = ServiceInterfaceRow(
        service_name="sts", http_method="GET", path="/healthz",
        source="code", extracted_at=datetime.now(),
    )
    session.add(iface)
    await session.commit()
    await session.refresh(iface)

    assert iface.business_summary is None
    assert iface.sensitivity is None
    assert iface.op_type is None
    assert iface.risk_level is None
