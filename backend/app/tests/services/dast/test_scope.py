"""Tests for the DAST authorization gate (FEAT-033)."""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import settings
from app.db import Base, make_sqlite_engine
from app.db.models import ServiceRecordRow
from app.services import project_config_store
from app.services.dast.scope import (
    REASON_BAD_TARGET_URL,
    REASON_HOST_NOT_ALLOWED,
    REASON_NO_TARGET_URL,
    REASON_OK,
    REASON_PROJECT_DISABLED,
    REASON_SERVICE_NOT_FOUND,
    host_in_allowlist,
    resolve_dast_target,
)


@pytest.fixture
async def factory():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest.fixture(autouse=True)
def _restore_settings():
    snap = {
        "DAST_ENABLED": settings.DAST_ENABLED,
        "DAST_SCOPE_ALLOWLIST": settings.DAST_SCOPE_ALLOWLIST,
    }
    yield
    for k, v in snap.items():
        setattr(settings, k, v)


async def _add_service(factory, *, project="p1", name="svc", url=None):
    async with factory() as s:
        now = datetime.now()
        s.add(ServiceRecordRow(
            project=project, group_name="g", name=name,
            repo_url="http://git/x.git", dast_target_url=url,
            created_at=now, updated_at=now,
        ))
        await s.commit()


# ── host_in_allowlist ────────────────────────────────────────────────


def test_exact_host_match():
    assert host_in_allowlist("staging.acme.internal", ["staging.acme.internal"])


def test_exact_host_case_insensitive():
    assert host_in_allowlist("Staging.ACME.internal", ["staging.acme.internal"])


def test_wildcard_matches_subdomain_not_apex():
    allow = ["*.staging.acme.internal"]
    assert host_in_allowlist("app.staging.acme.internal", allow)
    assert not host_in_allowlist("staging.acme.internal", allow)   # apex not matched


def test_empty_allowlist_never_matches():
    assert not host_in_allowlist("anything", [])


def test_none_host():
    assert not host_in_allowlist(None, ["*.x"])


def test_blank_entries_ignored():
    assert not host_in_allowlist("x.com", ["", "  "])


# ── resolve_dast_target: refusal branches ───────────────────────────


async def test_project_disabled(factory):
    settings.DAST_ENABLED = False
    await _add_service(factory, url="http://staging.acme.internal")
    async with factory() as s:
        d = await resolve_dast_target(s, project="p1", service_name="svc")
    assert not d.allowed
    assert d.reason == REASON_PROJECT_DISABLED
    assert d.base_url is None


async def test_service_not_found(factory):
    settings.DAST_ENABLED = True
    settings.DAST_SCOPE_ALLOWLIST = ["staging.acme.internal"]
    async with factory() as s:
        d = await resolve_dast_target(s, project="p1", service_name="ghost")
    assert not d.allowed
    assert d.reason == REASON_SERVICE_NOT_FOUND


async def test_no_target_url(factory):
    settings.DAST_ENABLED = True
    settings.DAST_SCOPE_ALLOWLIST = ["staging.acme.internal"]
    await _add_service(factory, url=None)
    async with factory() as s:
        d = await resolve_dast_target(s, project="p1", service_name="svc")
    assert not d.allowed
    assert d.reason == REASON_NO_TARGET_URL


async def test_bad_target_url(factory):
    settings.DAST_ENABLED = True
    settings.DAST_SCOPE_ALLOWLIST = ["staging.acme.internal"]
    await _add_service(factory, url="not-a-url")   # no scheme/host
    async with factory() as s:
        d = await resolve_dast_target(s, project="p1", service_name="svc")
    assert not d.allowed
    assert d.reason == REASON_BAD_TARGET_URL


async def test_host_not_allowed(factory):
    settings.DAST_ENABLED = True
    settings.DAST_SCOPE_ALLOWLIST = ["staging.acme.internal"]
    await _add_service(factory, url="http://prod.acme.internal/api")
    async with factory() as s:
        d = await resolve_dast_target(s, project="p1", service_name="svc")
    assert not d.allowed
    assert d.reason == REASON_HOST_NOT_ALLOWED


# ── resolve_dast_target: allowed ─────────────────────────────────────


async def test_allowed_exact(factory):
    settings.DAST_ENABLED = True
    settings.DAST_SCOPE_ALLOWLIST = ["staging.acme.internal"]
    await _add_service(factory, url="http://staging.acme.internal:8080/api")
    async with factory() as s:
        d = await resolve_dast_target(s, project="p1", service_name="svc")
    assert d.allowed
    assert d.reason == REASON_OK
    assert d.base_url == "http://staging.acme.internal:8080/api"


async def test_allowed_wildcard(factory):
    settings.DAST_ENABLED = True
    settings.DAST_SCOPE_ALLOWLIST = ["*.staging.acme.internal"]
    await _add_service(factory, url="https://app.staging.acme.internal")
    async with factory() as s:
        d = await resolve_dast_target(s, project="p1", service_name="svc")
    assert d.allowed


# ── per-project override authority ───────────────────────────────────


async def test_per_project_override_enables(factory):
    """Global OFF, but the project explicitly enables + allowlists → allowed.
    Proves the gate honors per-project config, not just global settings."""
    settings.DAST_ENABLED = False
    settings.DAST_SCOPE_ALLOWLIST = []
    await _add_service(factory, project="p1", url="http://staging.acme.internal")
    async with factory() as s:
        await project_config_store.set_overrides(s, "p1", {
            "DAST_ENABLED": True,
            "DAST_SCOPE_ALLOWLIST": ["staging.acme.internal"],
        })
        await s.commit()
    async with factory() as s:
        d = await resolve_dast_target(s, project="p1", service_name="svc")
    assert d.allowed
    assert d.base_url == "http://staging.acme.internal"


async def test_per_project_scoped_to_that_project(factory):
    """p1 enabled, p2 not → same target host is refused under p2."""
    settings.DAST_ENABLED = False
    settings.DAST_SCOPE_ALLOWLIST = []
    await _add_service(factory, project="p2", url="http://staging.acme.internal")
    async with factory() as s:
        await project_config_store.set_overrides(s, "p1", {
            "DAST_ENABLED": True,
            "DAST_SCOPE_ALLOWLIST": ["staging.acme.internal"],
        })
        await s.commit()
    async with factory() as s:
        d = await resolve_dast_target(s, project="p2", service_name="svc")
    assert not d.allowed
    assert d.reason == REASON_PROJECT_DISABLED
