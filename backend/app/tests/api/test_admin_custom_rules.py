"""Tests for custom AI rules CRUD + hot-merge into the corpus (FEAT-021 B2)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import settings
from app.db import Base, make_sqlite_engine
from app.main import create_app
from app.services.manifest import ServiceGroupManifest

TOKEN = "test-admin-token-cr"
HEADERS = {"X-Admin-Token": TOKEN}
BASE = "/api/admin/ai/custom-rules"


@pytest.fixture(autouse=True)
def _token(monkeypatch):
    monkeypatch.setattr(settings, "SCANNER_ADMIN_TOKEN", TOKEN)


@pytest.fixture(autouse=True)
def _reset_rules_module_state():
    """The custom-rule snapshot + read-registry cache are process globals;
    clear them around each test so cases don't leak into one another."""
    from app.api.routes import admin
    from app.services.rules import custom_store
    custom_store._SNAPSHOT.clear()
    admin._rules_registry_box.clear()
    yield
    custom_store._SNAPSHOT.clear()
    admin._rules_registry_box.clear()


@pytest.fixture
async def client():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    app = create_app(
        scanner=lambda sc: None,
        webhook_secret=None,
        manifest=ServiceGroupManifest(groups=[]),
    )
    app.state.session_factory = factory
    yield TestClient(app)
    await engine.dispose()


def _make(client, rule_id="CUSTOM-SQLI-1", cwes=None, enabled=True):
    return client.post(
        BASE,
        json={
            "rule_id": rule_id,
            "title": "Tenant-scoped SQL injection",
            "description": "Raw string concat of tenantId into SQL.",
            "cwes": cwes if cwes is not None else ["CWE-89"],
            "owasp_refs": ["API01:2023"],
            "enabled": enabled,
            "updated_by": "sec-eng",
        },
        headers=HEADERS,
    )


def test_auth_required(client):
    assert client.get(BASE).status_code == 401


def test_create_list_conflict(client):
    r = _make(client)
    assert r.status_code == 201
    assert r.json()["rule_id"] == "CUSTOM-SQLI-1"
    assert r.json()["enabled"] is True

    lst = client.get(BASE, headers=HEADERS).json()
    assert lst["total"] == 1
    assert "description" not in lst["items"][0]   # list omits heavy field

    # duplicate rule_id → 409
    assert _make(client).status_code == 409


def test_custom_rule_merges_into_corpus(client):
    _make(client, rule_id="CUSTOM-SQLI-2", cwes=["CWE-89"])

    # appears in the unified rules corpus tagged source=custom (hot-merge)
    r = client.get("/api/admin/ai/rules?source=custom", headers=HEADERS)
    ids = {i["rule_id"] for i in r.json()["items"]}
    assert "CUSTOM-SQLI-2" in ids

    # findable by its CWE alongside builtins
    r = client.get("/api/admin/ai/rules?cwe=CWE-89&limit=200", headers=HEADERS)
    assert "CUSTOM-SQLI-2" in {i["rule_id"] for i in r.json()["items"]}


def test_disable_removes_from_corpus_but_keeps_row(client):
    _make(client, rule_id="CUSTOM-X")
    # disable via PUT
    r = client.put(
        f"{BASE}/CUSTOM-X", json={"enabled": False}, headers=HEADERS,
    )
    assert r.status_code == 200 and r.json()["enabled"] is False
    # gone from corpus (snapshot only carries enabled)
    corpus = client.get("/api/admin/ai/rules?source=custom", headers=HEADERS).json()
    assert "CUSTOM-X" not in {i["rule_id"] for i in corpus["items"]}
    # but the row still exists (list shows disabled)
    assert client.get(f"{BASE}/CUSTOM-X", headers=HEADERS).status_code == 200


def test_delete(client):
    _make(client, rule_id="CUSTOM-DEL")
    assert client.delete(f"{BASE}/CUSTOM-DEL", headers=HEADERS).status_code == 204
    assert client.get(f"{BASE}/CUSTOM-DEL", headers=HEADERS).status_code == 404
    corpus = client.get("/api/admin/ai/rules?source=custom", headers=HEADERS).json()
    assert "CUSTOM-DEL" not in {i["rule_id"] for i in corpus["items"]}
