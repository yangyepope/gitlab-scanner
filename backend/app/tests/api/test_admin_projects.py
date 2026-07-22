"""Tests for multi-project projects/services CRUD (FEAT-024 M1)."""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import settings
from app.db import Base, ProjectRow, make_sqlite_engine
from app.main import create_app

TOKEN = "test-admin-token-proj"
HEADERS = {"X-Admin-Token": TOKEN}


@pytest.fixture(autouse=True)
def _token(monkeypatch):
    monkeypatch.setattr(settings, "SCANNER_ADMIN_TOKEN", TOKEN)
    # Ensure create_app(manifest=None) doesn't try to load a YAML file.
    monkeypatch.setattr(settings, "MANIFEST_PATH", None)


@pytest.fixture
async def client():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as s:
        s.add(ProjectRow(
            key="default", name="Default", enabled=True,
            created_at=datetime.now(),
        ))
        await s.commit()
    # manifest=None → db-managed mode (reload_manifest rebuilds from DB).
    app = create_app(scanner=lambda sc: None, webhook_secret=None)
    app.state.session_factory = factory
    yield TestClient(app)
    await engine.dispose()


def test_auth_required(client):
    assert client.get("/api/admin/projects").status_code == 401


def test_project_and_service_lifecycle(client):
    # create a second project
    r = client.post(
        "/api/admin/projects",
        json={"key": "proj-b", "name": "Project B", "created_by": "op"},
        headers=HEADERS,
    )
    assert r.status_code == 201
    assert r.json()["key"] == "proj-b"
    # duplicate → 409
    assert client.post(
        "/api/admin/projects", json={"key": "proj-b", "name": "x"},
        headers=HEADERS,
    ).status_code == 409

    # add a service to proj-b
    r = client.post(
        "/api/admin/projects/proj-b/services",
        json={"name": "svc-b", "repo_url": "http://git/b.git",
              "group_name": "gb", "language": "java"},
        headers=HEADERS,
    )
    assert r.status_code == 201
    assert r.json()["project"] == "proj-b"
    # service on missing project → 404
    assert client.post(
        "/api/admin/projects/ghost/services",
        json={"name": "x", "repo_url": "y"}, headers=HEADERS,
    ).status_code == 404

    # projects list shows both with counts
    lst = client.get("/api/admin/projects", headers=HEADERS).json()
    by_key = {p["key"]: p for p in lst["items"]}
    assert by_key["default"]["service_count"] == 0
    assert by_key["proj-b"]["service_count"] == 1

    # services list for proj-b
    svcs = client.get(
        "/api/admin/projects/proj-b/services", headers=HEADERS
    ).json()
    assert [s["name"] for s in svcs["items"]] == ["svc-b"]

    # the runtime manifest was rebuilt from DB and now routes svc-b's repo
    manifest = client.app.state.manifest
    assert "svc-b" in {s.name for s in manifest.all_services()}
    assert manifest.services_for_repo("http://git/b.git")[0].project == "proj-b"


def test_repo_cannot_span_projects(client):
    """ADR-0019: a repo_url belongs to exactly one project."""
    client.post("/api/admin/projects", json={"key": "p1", "name": "P1"}, headers=HEADERS)
    client.post("/api/admin/projects", json={"key": "p2", "name": "P2"}, headers=HEADERS)
    r1 = client.post(
        "/api/admin/projects/p1/services",
        json={"name": "s", "repo_url": "http://git/shared.git"}, headers=HEADERS,
    )
    assert r1.status_code == 201
    # same repo under a different project → 409
    r2 = client.post(
        "/api/admin/projects/p2/services",
        json={"name": "s2", "repo_url": "http://git/shared.git"}, headers=HEADERS,
    )
    assert r2.status_code == 409


def test_cannot_delete_default_project(client):
    assert client.delete(
        "/api/admin/projects/default", headers=HEADERS
    ).status_code == 400


def test_delete_project_cascades_services(client):
    client.post(
        "/api/admin/projects", json={"key": "temp", "name": "T"}, headers=HEADERS,
    )
    client.post(
        "/api/admin/projects/temp/services",
        json={"name": "s1", "repo_url": "r1"}, headers=HEADERS,
    )
    assert client.delete(
        "/api/admin/projects/temp", headers=HEADERS
    ).status_code == 204
    # project gone; its services gone from the assembled manifest
    keys = {p["key"] for p in client.get("/api/admin/projects", headers=HEADERS).json()["items"]}
    assert "temp" not in keys
    assert "s1" not in {s.name for s in client.app.state.manifest.all_services()}


# ── Per-project scan-config overrides (FEAT-027 M3) ──────────────────


def test_project_config_lists_overridable_keys(client):
    r = client.get("/api/admin/projects/default/config", headers=HEADERS)
    assert r.status_code == 200
    keys = {it["key"] for it in r.json()["items"]}
    assert keys == {
        "AI_ENGINE_VERIFY", "AI_ENGINE_VERIFY_SEVERITIES", "AI_ENGINE_CONCURRENCY",
        "DAST_ENABLED", "DAST_SCOPE_ALLOWLIST",
    }
    # nothing overridden yet → value == global_default for every key
    for it in r.json()["items"]:
        assert it["is_overridden"] is False
        assert it["value"] == it["global_default"]


def test_project_config_override_and_effective(client):
    r = client.put(
        "/api/admin/projects/default/config",
        json={"updates": {"AI_ENGINE_VERIFY": False}}, headers=HEADERS,
    )
    assert r.status_code == 200
    verify = {it["key"]: it for it in r.json()["items"]}["AI_ENGINE_VERIFY"]
    assert verify["is_overridden"] is True
    assert verify["value"] is False


def test_project_config_rejects_non_overridable_key(client):
    # A real Settings field, but not in the per-project allowlist.
    r = client.put(
        "/api/admin/projects/default/config",
        json={"updates": {"AI_ENGINE_MODEL": "x"}}, headers=HEADERS,
    )
    assert r.status_code == 400


def test_project_config_delete_falls_back(client):
    client.put(
        "/api/admin/projects/default/config",
        json={"updates": {"AI_ENGINE_CONCURRENCY": 1}}, headers=HEADERS,
    )
    assert client.delete(
        "/api/admin/projects/default/config/AI_ENGINE_CONCURRENCY", headers=HEADERS,
    ).status_code == 204
    # gone → 404 on second delete
    assert client.delete(
        "/api/admin/projects/default/config/AI_ENGINE_CONCURRENCY", headers=HEADERS,
    ).status_code == 404
    # back to global default
    item = {it["key"]: it for it in client.get(
        "/api/admin/projects/default/config", headers=HEADERS,
    ).json()["items"]}["AI_ENGINE_CONCURRENCY"]
    assert item["is_overridden"] is False


def test_project_config_unknown_project_404(client):
    assert client.get(
        "/api/admin/projects/nope/config", headers=HEADERS,
    ).status_code == 404
    assert client.put(
        "/api/admin/projects/nope/config",
        json={"updates": {"AI_ENGINE_VERIFY": True}}, headers=HEADERS,
    ).status_code == 404


def test_delete_project_cascades_config(client):
    client.post(
        "/api/admin/projects", json={"key": "cfgp", "name": "C"}, headers=HEADERS,
    )
    client.put(
        "/api/admin/projects/cfgp/config",
        json={"updates": {"AI_ENGINE_VERIFY": False}}, headers=HEADERS,
    )
    assert client.delete(
        "/api/admin/projects/cfgp", headers=HEADERS,
    ).status_code == 204
    # recreate same key → no stale override survives
    client.post(
        "/api/admin/projects", json={"key": "cfgp", "name": "C"}, headers=HEADERS,
    )
    item = {it["key"]: it for it in client.get(
        "/api/admin/projects/cfgp/config", headers=HEADERS,
    ).json()["items"]}["AI_ENGINE_VERIFY"]
    assert item["is_overridden"] is False
