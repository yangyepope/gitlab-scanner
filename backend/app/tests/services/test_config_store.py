"""Unit tests for the runtime config store (FEAT-008)."""
from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import settings
from app.db import Base, make_sqlite_engine
from app.db.models import AppConfigRow
from app.services import config_store


@pytest.fixture
async def factory():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest.fixture(autouse=True)
def _restore_settings():
    """Snapshot + restore every configurable field the tests mutate."""
    keys = [
        "SEMGREP_TIMEOUT_SECONDS", "AI_ENGINE_VERIFY", "SEMGREP_RULES",
        "AI_ENGINE_MODEL", "MAX_CONCURRENT_PULLS", "GITLAB_ACCESS_TOKEN",
    ]
    snapshot = {k: getattr(settings, k) for k in keys}
    yield
    for k, v in snapshot.items():
        setattr(settings, k, v)


def test_coerce_validates_type_and_constraints():
    # int field with ge=1 constraint
    assert config_store._coerce("SEMGREP_TIMEOUT_SECONDS", 120) == 120
    # bool field
    assert config_store._coerce("AI_ENGINE_VERIFY", True) is True
    # list field
    assert config_store._coerce("SEMGREP_RULES", ["p/java"]) == ["p/java"]


def test_coerce_rejects_out_of_range():
    # SEMGREP_TIMEOUT_SECONDS has ge=10
    with pytest.raises(config_store.ConfigError):
        config_store._coerce("SEMGREP_TIMEOUT_SECONDS", 5)


def test_coerce_rejects_unknown_key():
    with pytest.raises(config_store.ConfigError):
        config_store._coerce("NOT_A_REAL_KEY", 1)


def test_coerce_rejects_wrong_type():
    with pytest.raises(config_store.ConfigError):
        config_store._coerce("AI_ENGINE_VERIFY", "not-a-bool-ish")


def test_apply_to_settings_pushes_values():
    config_store.apply_to_settings({"SEMGREP_TIMEOUT_SECONDS": 222})
    assert settings.SEMGREP_TIMEOUT_SECONDS == 222


async def test_set_and_load_roundtrip(factory):
    async with factory() as s:
        restart = await config_store.set_overrides(
            s, {"AI_ENGINE_MODEL": "claude-x", "MAX_CONCURRENT_PULLS": 9},
            updated_by="tester",
        )
        await s.commit()
    # No restart-required keys in this batch
    assert restart == []
    # Applied to the live singleton
    assert settings.AI_ENGINE_MODEL == "claude-x"
    assert settings.MAX_CONCURRENT_PULLS == 9
    # Persisted
    async with factory() as s:
        overrides = await config_store.load_overrides(s)
    assert overrides["AI_ENGINE_MODEL"] == "claude-x"
    assert overrides["MAX_CONCURRENT_PULLS"] == 9


async def test_set_overrides_all_or_nothing(factory):
    async with factory() as s:
        with pytest.raises(config_store.ConfigError):
            await config_store.set_overrides(
                s, {"SEMGREP_TIMEOUT_SECONDS": 300, "BOGUS_KEY": 1},
            )
    # The valid key must NOT have been persisted (validated before any write)
    async with factory() as s:
        overrides = await config_store.load_overrides(s)
    assert "SEMGREP_TIMEOUT_SECONDS" not in overrides


async def test_set_overrides_reports_restart_keys(factory):
    async with factory() as s:
        restart = await config_store.set_overrides(s, {"LOG_LEVEL": "DEBUG"})
        await s.commit()
    assert restart == ["LOG_LEVEL"]


async def test_delete_override(factory):
    async with factory() as s:
        await config_store.set_overrides(s, {"MAX_CONCURRENT_PULLS": 7})
        await s.commit()
    async with factory() as s:
        existed = await config_store.delete_override(s, "MAX_CONCURRENT_PULLS")
        await s.commit()
    assert existed is True
    async with factory() as s:
        overrides = await config_store.load_overrides(s)
    assert "MAX_CONCURRENT_PULLS" not in overrides


async def test_apply_startup_overrides(factory):
    async with factory() as s:
        s.add(AppConfigRow(
            key="GITLAB_ACCESS_TOKEN", value="glpat-fromdb",
            updated_at=__import__("datetime").datetime.now(),
        ))
        await s.commit()
    async with factory() as s:
        applied = await config_store.apply_startup_overrides(s)
    assert applied["GITLAB_ACCESS_TOKEN"] == "glpat-fromdb"
    assert settings.GITLAB_ACCESS_TOKEN == "glpat-fromdb"


def test_describe_marks_overridden_and_restart():
    items = {d["key"]: d for d in config_store.describe({"AI_ENGINE_MODEL"})}
    assert items["AI_ENGINE_MODEL"]["is_overridden"] is True
    assert items["SEMGREP_TIMEOUT_SECONDS"]["is_overridden"] is False
    assert items["LOG_LEVEL"]["requires_restart"] is True
    assert items["SEMGREP_TIMEOUT_SECONDS"]["requires_restart"] is False


def test_registry_keys_are_real_settings_fields():
    """Tripwire: every configurable/restart key must exist on Settings.

    Catches drift when a Settings field is renamed/removed but the config
    registry isn't updated — otherwise the key would silently become
    non-configurable (rejected as 'unknown') with no other signal.
    """
    from app.core.config import Settings
    fields = set(Settings.model_fields)
    unknown_cat = [k for k in config_store._CATEGORY if k not in fields]
    unknown_restart = [k for k in config_store._RESTART_KEYS if k not in fields]
    assert unknown_cat == [], f"_CATEGORY has non-Settings keys: {unknown_cat}"
    assert unknown_restart == [], f"_RESTART_KEYS has non-Settings keys: {unknown_restart}"
    # Every restart key must also be categorized (so it shows up in describe()).
    uncategorized = [k for k in config_store._RESTART_KEYS if k not in config_store._CATEGORY]
    assert uncategorized == [], f"_RESTART_KEYS not in _CATEGORY: {uncategorized}"
