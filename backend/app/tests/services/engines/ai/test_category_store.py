"""Tests for the DB-backed AI HuntCategory store (FEAT-017 phase A).

Covers the zero-regression contract: empty table → code-constant fallback;
seed is idempotent per-name and preserves operator edits; disabled rows are
excluded; the CATEGORY_TO_QUERIES mapping is seeded onto the row.
"""
from __future__ import annotations

import pytest_asyncio
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import Base, make_sqlite_engine
from app.db.models import AiHuntCategoryRow
from app.services.engines.ai.categories import (
    DEFAULT_CATEGORIES,
    OWASP_LLM_TOP10,
)
from app.services.engines.ai.category_store import (
    load_hunt_categories,
    seed_builtin_categories,
)


@pytest_asyncio.fixture
async def session_factory():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    await engine.dispose()


async def test_empty_table_falls_back_to_code_constants(session_factory):
    async with session_factory() as s:
        base, llm = await load_hunt_categories(s)
    assert [c.name for c in base] == [c.name for c in DEFAULT_CATEGORIES]
    assert [c.name for c in llm] == [c.name for c in OWASP_LLM_TOP10]


async def test_seed_then_load_matches_constants(session_factory):
    async with session_factory() as s:
        n = await seed_builtin_categories(s)
        await s.commit()
    assert n == len(DEFAULT_CATEGORIES) + len(OWASP_LLM_TOP10)

    async with session_factory() as s:
        base, llm = await load_hunt_categories(s)
    assert len(base) == len(DEFAULT_CATEGORIES)
    assert len(llm) == len(OWASP_LLM_TOP10)

    by_name = {c.name: c for c in base}
    # Prompt text round-trips byte-for-byte.
    src = DEFAULT_CATEGORIES[0]
    assert by_name[src.name].system_prompt == src.system_prompt
    assert by_name[src.name].user_prompt_template == src.user_prompt_template
    # CATEGORY_TO_QUERIES mapping seeded onto the row.
    assert "API01:2023" in by_name["owasp_api01_bola"].owasp_refs
    assert "CWE-639" in by_name["owasp_api01_bola"].cwes


async def test_seed_idempotent_and_preserves_edits(session_factory):
    async with session_factory() as s:
        await seed_builtin_categories(s)
        await s.commit()
    # Operator edits one builtin.
    async with session_factory() as s:
        row = (await s.scalars(
            select(AiHuntCategoryRow).where(
                AiHuntCategoryRow.name == "owasp_api01_bola"
            )
        )).one()
        row.enabled = False
        row.system_prompt = "EDITED PROMPT"
        await s.commit()
    # Re-seed (e.g. restart) inserts nothing and doesn't clobber the edit.
    async with session_factory() as s:
        n = await seed_builtin_categories(s)
        await s.commit()
    assert n == 0
    async with session_factory() as s:
        row = (await s.scalars(
            select(AiHuntCategoryRow).where(
                AiHuntCategoryRow.name == "owasp_api01_bola"
            )
        )).one()
        assert row.enabled is False
        assert row.system_prompt == "EDITED PROMPT"
        total = await s.scalar(select(func.count(AiHuntCategoryRow.id)))
    assert total == len(DEFAULT_CATEGORIES) + len(OWASP_LLM_TOP10)


async def test_disabled_rows_excluded_from_load(session_factory):
    async with session_factory() as s:
        await seed_builtin_categories(s)
        await s.commit()
    async with session_factory() as s:
        row = (await s.scalars(
            select(AiHuntCategoryRow).where(
                AiHuntCategoryRow.name == "owasp_api01_bola"
            )
        )).one()
        row.enabled = False
        await s.commit()
    async with session_factory() as s:
        base, _ = await load_hunt_categories(s)
    assert "owasp_api01_bola" not in {c.name for c in base}
