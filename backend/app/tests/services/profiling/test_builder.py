"""SystemProfileBuilder — full build + source-free rebuild + AI degrade."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import Base, make_sqlite_engine
from app.db.models import ServiceInterfaceRow
from app.services.engines.ai.client import CompletionResult
from app.services.profiling import PROFILE_VERSION, SystemProfileBuilder

_POM = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent><groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.1.0</version></parent>
</project>
"""


class _FakeClient:
    def __init__(self, *, configured: bool = True, fail: bool = False) -> None:
        self._configured = configured
        self._fail = fail

    def is_configured(self) -> bool:
        return self._configured

    async def complete(self, *, system, user, model=None) -> CompletionResult:
        if self._fail:
            return CompletionResult(text="", failed=True, failure_reason="boom")
        return CompletionResult(
            text='{"narrative":"a system","key_flows":'
            '[{"name":"login","steps":["POST /login","issue token"],'
            '"narrative":"auth"}]}',
            input_tokens=11, output_tokens=7, model="fake-model",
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


async def _seed(session: AsyncSession) -> None:
    session.add(ServiceInterfaceRow(
        service_name="svc", project="default", http_method="GET",
        path="/api/x", handler="x.C.get", risk_level="P1",
        extracted_at=datetime.now(),
    ))
    await session.commit()


async def test_build_full(session: AsyncSession, tmp_path: Path) -> None:
    await _seed(session)
    (tmp_path / "pom.xml").write_text(_POM, encoding="utf-8")
    builder = SystemProfileBuilder(client=_FakeClient())

    result = await builder.build(
        session, service_name="svc", sha="abc", project="default",
        code_root=tmp_path, declared_language="java",
    )

    assert result.framework["framework"] == "Spring Boot"
    assert result.framework["framework_version"] == "3.1.0"
    assert result.surface["total_endpoints"] == 1
    assert result.narrative == "a system"
    assert result.flow["key_flows"][0]["name"] == "login"
    assert result.generator_version == PROFILE_VERSION
    assert result.model == "fake-model"
    # recon: the seeded P1 interface is an entry point (references its id).
    assert result.recon["entry_points"][0]["risk"] == "P1"
    assert "not_derivable_from_code" in result.recon


async def test_rebuild_reuses_framework(session: AsyncSession) -> None:
    await _seed(session)
    builder = SystemProfileBuilder(client=_FakeClient())
    stored = {"framework": "Spring Boot", "framework_version": "9.9"}

    result = await builder.rebuild(
        session, service_name="svc", sha="abc", project="default",
        framework=stored,
    )
    # framework carried through verbatim (no code re-read); aggregates fresh.
    assert result.framework == stored
    assert result.surface["total_endpoints"] == 1
    assert result.narrative == "a system"


async def test_ai_unconfigured_degrades(session: AsyncSession, tmp_path: Path) -> None:
    await _seed(session)
    (tmp_path / "pom.xml").write_text(_POM, encoding="utf-8")
    builder = SystemProfileBuilder(client=_FakeClient(configured=False))

    result = await builder.build(
        session, service_name="svc", sha="abc", project="default",
        code_root=tmp_path,
    )
    # Deterministic parts still present; narrative marked degraded.
    assert result.framework["framework"] == "Spring Boot"
    assert result.surface["total_endpoints"] == 1
    assert "AI 合成不可用" in (result.narrative or "")
    assert result.flow["key_flows"] == []


async def test_ai_call_failure_degrades(session: AsyncSession, tmp_path: Path) -> None:
    await _seed(session)
    (tmp_path / "pom.xml").write_text(_POM, encoding="utf-8")
    builder = SystemProfileBuilder(client=_FakeClient(fail=True))

    result = await builder.build(
        session, service_name="svc", sha="abc", project="default",
        code_root=tmp_path,
    )
    assert "AI 合成不可用" in (result.narrative or "")
