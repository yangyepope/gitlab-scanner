"""Tests for the AI hunt-category CRUD admin endpoints (FEAT-017 phase A)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import settings
from app.db import Base, make_sqlite_engine
from app.main import create_app
from app.services.engines.ai.category_store import seed_builtin_categories
from app.services.manifest import ServiceGroupManifest

TOKEN = "test-admin-token-cat"
HEADERS = {"X-Admin-Token": TOKEN}
BASE = "/api/admin/ai/categories"


@pytest.fixture(autouse=True)
def _token(monkeypatch):
    monkeypatch.setattr(settings, "SCANNER_ADMIN_TOKEN", TOKEN)


@pytest.fixture
async def app_and_factory():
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
    yield app, factory
    await engine.dispose()


@pytest.fixture
def client(app_and_factory) -> TestClient:
    return TestClient(app_and_factory[0])


async def _seed(factory) -> None:
    async with factory() as s:
        await seed_builtin_categories(s)
        await s.commit()


def test_auth_required(client):
    assert client.get(BASE).status_code == 401


def test_list_empty_before_seed(client):
    r = client.get(BASE, headers=HEADERS)
    assert r.status_code == 200
    assert r.json() == {"total": 0, "items": []}


async def test_list_and_get_after_seed(app_and_factory):
    app, factory = app_and_factory
    await _seed(factory)
    c = TestClient(app)

    r = c.get(BASE, headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 22            # 12 default + 10 llm
    names = {i["name"] for i in body["items"]}
    assert "owasp_api01_bola" in names

    # filter by is_llm via source is builtin for all; check enabled filter
    r = c.get(f"{BASE}?enabled=true", headers=HEADERS)
    assert r.json()["total"] == 22

    # detail carries the full prompt + mapping
    r = c.get(f"{BASE}/owasp_api01_bola", headers=HEADERS)
    assert r.status_code == 200
    d = r.json()
    assert d["source"] == "builtin"
    assert "API01:2023" in d["owasp_refs"]
    assert len(d["system_prompt"]) > 0
    assert "{service_context}" in d["user_prompt_template"]

    assert c.get(f"{BASE}/does-not-exist", headers=HEADERS).status_code == 404


async def test_create_custom_then_conflict(app_and_factory):
    app, factory = app_and_factory
    c = TestClient(app)
    payload = {
        "name": "my_custom_rule",
        "system_prompt": "You are a custom auditor.",
        "user_prompt_template": "Audit {service_context} {file_path} {code} {rules_block}",
        "cwes": ["CWE-79"],
        "updated_by": "tester",
    }
    r = c.post(BASE, json=payload, headers=HEADERS)
    assert r.status_code == 201
    assert r.json()["source"] == "custom"
    assert r.json()["cwes"] == ["CWE-79"]

    # duplicate name → 409
    assert c.post(BASE, json=payload, headers=HEADERS).status_code == 409


async def test_put_edits_builtin_and_disable(app_and_factory):
    app, factory = app_and_factory
    await _seed(factory)
    c = TestClient(app)

    r = c.put(
        f"{BASE}/owasp_api01_bola",
        json={"enabled": False, "system_prompt": "NEW PROMPT", "updated_by": "op"},
        headers=HEADERS,
    )
    assert r.status_code == 200
    assert r.json()["enabled"] is False
    assert r.json()["system_prompt"] == "NEW PROMPT"

    # reflected on subsequent GET; excluded from enabled=true list
    assert c.get(f"{BASE}/owasp_api01_bola", headers=HEADERS).json()["enabled"] is False
    enabled_names = {
        i["name"] for i in c.get(f"{BASE}?enabled=true", headers=HEADERS).json()["items"]
    }
    assert "owasp_api01_bola" not in enabled_names

    assert c.put(f"{BASE}/nope", json={"enabled": False}, headers=HEADERS).status_code == 404


async def test_delete_custom_ok_builtin_rejected(app_and_factory):
    app, factory = app_and_factory
    await _seed(factory)
    c = TestClient(app)

    # builtin can't be deleted
    assert c.delete(f"{BASE}/owasp_api01_bola", headers=HEADERS).status_code == 400

    # custom can
    c.post(
        BASE,
        json={
            "name": "tmp_custom",
            "system_prompt": "x",
            "user_prompt_template": "y",
        },
        headers=HEADERS,
    )
    assert c.delete(f"{BASE}/tmp_custom", headers=HEADERS).status_code == 204
    assert c.get(f"{BASE}/tmp_custom", headers=HEADERS).status_code == 404
