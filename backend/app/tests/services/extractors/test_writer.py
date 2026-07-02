"""Tests for extractor writer — upsert_interfaces + upsert_feign_interfaces.

Exercises the full path: ExtractedInterface / ExtractedFeignInterface →
SQLite row, including:
  - First insert
  - Re-extraction updates source fields but preserves AI-enriched fields
  - Endpoints removed from source get deleted from the table
  - Feign methods are replace-all per interface
"""
from __future__ import annotations

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import (
    Base,
    ServiceFeignInterfaceRow,
    ServiceFeignMethodRow,
    ServiceInterfaceRow,
    make_sqlite_engine,
)
from app.services.extractors import (
    ExtractedFeignInterface,
    ExtractedFeignMethod,
    ExtractedInterface,
    upsert_feign_interfaces,
    upsert_interfaces,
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


# ── upsert_interfaces ────────────────────────────────────────────────


async def test_first_write_inserts_rows(session: AsyncSession) -> None:
    ifaces = [
        ExtractedInterface(
            http_method="GET",
            path="/api/users",
            handler_class="com.x.UserController",
            handler_method="list",
            file_path="src/main/java/UserController.java",
            line_number=10,
            description="列出用户",
        ),
        ExtractedInterface(
            http_method="POST",
            path="/api/users",
            handler_class="com.x.UserController",
            handler_method="create",
            file_path="src/main/java/UserController.java",
            line_number=20,
            description="创建用户",
        ),
    ]

    report = await upsert_interfaces(
        session, service_name="users", sha="sha-1", interfaces=ifaces
    )
    await session.commit()

    assert report.inserted == 2
    assert report.updated == 0
    assert report.deleted_stale == 0

    rows = (await session.scalars(
        select(ServiceInterfaceRow).order_by(ServiceInterfaceRow.http_method)
    )).all()
    assert len(rows) == 2
    get = rows[0]
    assert get.handler == "com.x.UserController.list"
    assert get.description == "列出用户"
    assert get.source_sha == "sha-1"
    assert get.business_summary is None      # AI-enriched, untouched


async def test_re_extract_updates_in_place_preserves_ai_fields(
    session: AsyncSession,
) -> None:
    # 1) Initial extraction
    await upsert_interfaces(
        session, service_name="users", sha="sha-1",
        interfaces=[ExtractedInterface(
            http_method="GET", path="/api/users",
            handler_class="com.x.UserController", handler_method="list",
            description="old description",
        )],
    )
    await session.commit()

    # 2) Simulate AI enrichment filling in business fields
    row = (await session.scalars(select(ServiceInterfaceRow))).one()
    row.business_summary = "AI-derived: List all users"
    row.sensitivity = "high"
    row.op_type = "read"
    row.risk_level = "P1"
    await session.commit()

    # 3) Re-extract with refreshed description + line number
    report = await upsert_interfaces(
        session, service_name="users", sha="sha-2",
        interfaces=[ExtractedInterface(
            http_method="GET", path="/api/users",
            handler_class="com.x.UserController", handler_method="list",
            description="updated description from javadoc",
            line_number=42,
        )],
    )
    await session.commit()

    assert report.inserted == 0
    assert report.updated == 1

    row = (await session.scalars(select(ServiceInterfaceRow))).one()
    # Source-extracted fields refreshed
    assert row.description == "updated description from javadoc"
    assert row.line_number == 42
    assert row.source_sha == "sha-2"
    # AI-enriched fields PRESERVED
    assert row.business_summary == "AI-derived: List all users"
    assert row.sensitivity == "high"
    assert row.op_type == "read"
    assert row.risk_level == "P1"


async def test_stale_endpoint_deleted(session: AsyncSession) -> None:
    # First extraction: two endpoints
    await upsert_interfaces(
        session, service_name="users", sha="sha-1",
        interfaces=[
            ExtractedInterface(
                http_method="GET", path="/api/users",
                handler_class="X", handler_method="a",
            ),
            ExtractedInterface(
                http_method="DELETE", path="/api/users/{id}",
                handler_class="X", handler_method="b",
            ),
        ],
    )
    await session.commit()

    # Re-extract: only GET survives; DELETE was removed from source
    report = await upsert_interfaces(
        session, service_name="users", sha="sha-2",
        interfaces=[ExtractedInterface(
            http_method="GET", path="/api/users",
            handler_class="X", handler_method="a",
        )],
    )
    await session.commit()

    assert report.updated == 1
    assert report.deleted_stale == 1

    paths = [
        r.path for r in (await session.scalars(select(ServiceInterfaceRow))).all()
    ]
    assert paths == ["/api/users"]


async def test_empty_batch_deletes_all_for_service(
    session: AsyncSession,
) -> None:
    await upsert_interfaces(
        session, service_name="users", sha="sha-1",
        interfaces=[ExtractedInterface(
            http_method="GET", path="/x",
            handler_class="X", handler_method="x",
        )],
    )
    await session.commit()

    # Service deleted all endpoints
    report = await upsert_interfaces(
        session, service_name="users", sha="sha-2", interfaces=[]
    )
    await session.commit()

    assert report.deleted_stale == 1
    rows = (await session.scalars(select(ServiceInterfaceRow))).all()
    assert rows == []


async def test_stale_delete_scoped_to_service(
    session: AsyncSession,
) -> None:
    """Re-extracting service A must not touch service B's rows."""
    await upsert_interfaces(
        session, service_name="a", sha="sha-1",
        interfaces=[ExtractedInterface(
            http_method="GET", path="/a",
            handler_class="A", handler_method="x",
        )],
    )
    await upsert_interfaces(
        session, service_name="b", sha="sha-1",
        interfaces=[ExtractedInterface(
            http_method="GET", path="/b",
            handler_class="B", handler_method="x",
        )],
    )
    await session.commit()

    # Re-extract `a` with a new set — `b` must remain untouched
    await upsert_interfaces(
        session, service_name="a", sha="sha-2",
        interfaces=[ExtractedInterface(
            http_method="POST", path="/a",
            handler_class="A", handler_method="y",
        )],
    )
    await session.commit()

    rows = (await session.scalars(
        select(ServiceInterfaceRow).order_by(ServiceInterfaceRow.service_name)
    )).all()
    services = sorted((r.service_name, r.http_method, r.path) for r in rows)
    assert services == [("a", "POST", "/a"), ("b", "GET", "/b")]


# ── upsert_feign_interfaces ──────────────────────────────────────────


def _make_feign(
    *,
    fqn: str = "com.x.tap.client.TenantClient",
    target: str = "tap",
    url: str = "${service.url.tap:}",
    resolution: str = "variable",
    description: str | None = "TAP 租户服务客户端",
    methods: list[ExtractedFeignMethod] | None = None,
) -> ExtractedFeignInterface:
    return ExtractedFeignInterface(
        interface_fqn=fqn,
        target_service=target,
        base_url=url,
        resolution=resolution,
        description=description,
        file_path="tap-client/TenantClient.java",
        line_number=10,
        methods=methods or [ExtractedFeignMethod(
            http_method="GET",
            path="/tenant/list",
            handler_method="listTenants",
            line_number=15,
            description="列出租户",
        )],
    )


async def test_feign_first_write(session: AsyncSession) -> None:
    report = await upsert_feign_interfaces(
        session, service_name="tap", sha="sha-1",
        feign_interfaces=[_make_feign()],
    )
    await session.commit()

    assert report.interfaces_inserted == 1
    assert report.methods_written == 1
    assert report.interfaces_deleted_stale == 0

    iface = (await session.scalars(select(ServiceFeignInterfaceRow))).one()
    assert iface.target_service == "tap"
    assert iface.resolution == "variable"
    assert iface.description == "TAP 租户服务客户端"

    method = (await session.scalars(select(ServiceFeignMethodRow))).one()
    assert method.path == "/tenant/list"
    assert method.description == "列出租户"


async def test_feign_re_extract_replaces_methods(
    session: AsyncSession,
) -> None:
    # First: 1 method
    await upsert_feign_interfaces(
        session, service_name="tap", sha="sha-1",
        feign_interfaces=[_make_feign(methods=[
            ExtractedFeignMethod(
                http_method="GET", path="/old", handler_method="oldOne",
                line_number=10, description="old",
            ),
        ])],
    )
    await session.commit()

    # Re-extract: same interface, different method set
    await upsert_feign_interfaces(
        session, service_name="tap", sha="sha-2",
        feign_interfaces=[_make_feign(methods=[
            ExtractedFeignMethod(
                http_method="POST", path="/new", handler_method="newOne",
                line_number=11, description="new",
            ),
            ExtractedFeignMethod(
                http_method="GET", path="/another", handler_method="anotherOne",
                line_number=20, description="another",
            ),
        ])],
    )
    await session.commit()

    methods = (await session.scalars(
        select(ServiceFeignMethodRow).order_by(ServiceFeignMethodRow.path)
    )).all()
    paths = [m.path for m in methods]
    assert paths == ["/another", "/new"]   # /old was wiped


async def test_feign_stale_interface_cascades_method_delete(
    session: AsyncSession,
) -> None:
    # First: 2 interfaces
    a = _make_feign(fqn="com.x.A")
    b = _make_feign(fqn="com.x.B")
    await upsert_feign_interfaces(
        session, service_name="tap", sha="sha-1", feign_interfaces=[a, b],
    )
    await session.commit()

    # Re-extract: only A survives
    report = await upsert_feign_interfaces(
        session, service_name="tap", sha="sha-2", feign_interfaces=[a],
    )
    await session.commit()

    assert report.interfaces_deleted_stale == 1

    ifaces = (await session.scalars(select(ServiceFeignInterfaceRow))).all()
    assert [i.interface_fqn for i in ifaces] == ["com.x.A"]

    # Methods of B should have been cascade-deleted
    methods = (await session.scalars(select(ServiceFeignMethodRow))).all()
    assert len(methods) == 1   # only A's one method left


async def test_feign_stale_scoped_to_service(session: AsyncSession) -> None:
    a_feign = _make_feign(fqn="com.x.A")
    b_feign = _make_feign(fqn="com.x.B")
    await upsert_feign_interfaces(
        session, service_name="svc-a", sha="sha-1", feign_interfaces=[a_feign],
    )
    await upsert_feign_interfaces(
        session, service_name="svc-b", sha="sha-1", feign_interfaces=[b_feign],
    )
    await session.commit()

    # Re-extract svc-a with empty set — must not touch svc-b
    report = await upsert_feign_interfaces(
        session, service_name="svc-a", sha="sha-2", feign_interfaces=[],
    )
    await session.commit()

    assert report.interfaces_deleted_stale == 1
    surviving = (await session.scalars(
        select(ServiceFeignInterfaceRow)
    )).all()
    assert len(surviving) == 1
    assert surviving[0].service_name == "svc-b"


async def test_feign_empty_input_deletes_all(session: AsyncSession) -> None:
    await upsert_feign_interfaces(
        session, service_name="tap", sha="sha-1",
        feign_interfaces=[_make_feign()],
    )
    await session.commit()

    report = await upsert_feign_interfaces(
        session, service_name="tap", sha="sha-2", feign_interfaces=[],
    )
    await session.commit()

    assert report.interfaces_deleted_stale == 1
    assert (await session.scalars(select(ServiceFeignInterfaceRow))).all() == []
    assert (await session.scalars(select(ServiceFeignMethodRow))).all() == []
