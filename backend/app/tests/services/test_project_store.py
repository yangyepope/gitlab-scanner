"""Tests for project_store: import + assemble manifest from DB (FEAT-024 M1)."""
from __future__ import annotations

import pytest_asyncio
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import Base, make_sqlite_engine
from app.db.models import ProjectRow, ServiceRecordRow
from app.models import Service, ServiceGroup
from app.services.manifest import ServiceGroupManifest
from app.services.project_store import (
    build_manifest_from_db,
    ensure_project,
    import_manifest_to_db,
)


@pytest_asyncio.fixture
async def session_factory():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    await engine.dispose()


def _manifest() -> ServiceGroupManifest:
    return ServiceGroupManifest(groups=[
        ServiceGroup(name="g1", services=[
            Service(name="a", repo_url="http://git/a.git", language="java"),
            Service(name="b", repo_url="http://git/b.git",
                    language=["java", "kotlin"]),
        ]),
    ])


async def test_ensure_project_idempotent(session_factory):
    async with session_factory() as s:
        await ensure_project(s, "proj-x")
        await ensure_project(s, "proj-x")
        await s.commit()
    async with session_factory() as s:
        n = await s.scalar(
            select(func.count(ProjectRow.id)).where(ProjectRow.key == "proj-x")
        )
    assert n == 1


async def test_import_is_one_time_and_assembles(session_factory):
    async with session_factory() as s:
        inserted = await import_manifest_to_db(s, _manifest())
        await s.commit()
    assert inserted == 2

    # Re-import is a no-op (table non-empty) — console edits never clobbered.
    async with session_factory() as s:
        again = await import_manifest_to_db(s, _manifest())
        await s.commit()
    assert again == 0

    # Each manifest group became its own project (no `default`).
    async with session_factory() as s:
        keys = set((await s.scalars(select(ProjectRow.key))).all())
        manifest = await build_manifest_from_db(s)
    assert "default" not in keys
    assert "g1" in keys
    svcs = {sv.name: sv for sv in manifest.all_services()}
    assert set(svcs) == {"a", "b"}
    assert svcs["a"].project == "g1" and svcs["a"].group == "g1"
    assert svcs["b"].language == ["java", "kotlin"]   # list round-trips


async def test_disabled_project_excluded_from_manifest(session_factory):
    from datetime import datetime

    async with session_factory() as s:
        await import_manifest_to_db(s, _manifest())
        now = datetime.now()
        s.add(ProjectRow(key="off", name="Off", enabled=False, created_at=now))
        s.add(ServiceRecordRow(
            project="off", group_name="g", name="z", repo_url="http://git/z.git",
            ref="main", path_in_repo=".", language="java", service_type="service",
            enabled=True, created_at=now, updated_at=now,
        ))
        await s.commit()
    async with session_factory() as s:
        manifest = await build_manifest_from_db(s)
    assert "z" not in {sv.name for sv in manifest.all_services()}   # disabled project hidden
