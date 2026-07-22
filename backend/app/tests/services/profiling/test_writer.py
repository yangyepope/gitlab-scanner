"""upsert_system_profile idempotency + has_current_profile resume check."""
from __future__ import annotations

import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import Base, make_sqlite_engine
from app.db.models import ServiceSystemProfileRow
from app.services.profiling import (
    ProfileResult,
    has_current_profile,
    upsert_system_profile,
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


def _result(narrative: str, version: str = "v1+aaaa") -> ProfileResult:
    return ProfileResult(
        framework={"framework": "Spring Boot"},
        surface={"total_endpoints": 3},
        flow={"key_flows": []},
        risks={"open_total": 1},
        narrative=narrative,
        generator_version=version,
        model="m", input_tokens=1, output_tokens=2,
    )


async def test_insert_then_update_is_idempotent(session: AsyncSession) -> None:
    inserted = await upsert_system_profile(
        session, service_name="svc", sha="abc", project="default",
        result=_result("first"),
    )
    await session.commit()
    assert inserted is True

    updated = await upsert_system_profile(
        session, service_name="svc", sha="abc", project="default",
        result=_result("second"),
    )
    await session.commit()
    assert updated is False

    rows = (await session.scalars(
        select(ServiceSystemProfileRow).where(
            ServiceSystemProfileRow.service_name == "svc",
        )
    )).all()
    assert len(rows) == 1              # one row per (project, service, sha)
    assert rows[0].narrative == "second"


async def test_has_current_profile_version_gated(session: AsyncSession) -> None:
    await upsert_system_profile(
        session, service_name="svc", sha="abc", project="default",
        result=_result("x", version="v1+old"),
    )
    await session.commit()

    assert await has_current_profile(
        session, service_name="svc", sha="abc", project="default",
        generator_version="v1+old",
    ) is True
    # a bumped generator version invalidates the row → regenerate.
    assert await has_current_profile(
        session, service_name="svc", sha="abc", project="default",
        generator_version="v1+new",
    ) is False
    # a different sha has no profile yet.
    assert await has_current_profile(
        session, service_name="svc", sha="zzz", project="default",
        generator_version="v1+old",
    ) is False
