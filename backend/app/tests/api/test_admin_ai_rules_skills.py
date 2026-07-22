"""Tests for the read-only AI rules + skills browse endpoints (FEAT-020 B1).

These exercise the real on-disk corpus (data/rules/*, data/skills/*), so
they double as a sanity check that the corpus loads.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import settings
from app.db import Base, make_sqlite_engine
from app.main import create_app
from app.services.manifest import ServiceGroupManifest

TOKEN = "test-admin-token-rs"
HEADERS = {"X-Admin-Token": TOKEN}


@pytest.fixture(autouse=True)
def _token(monkeypatch):
    monkeypatch.setattr(settings, "SCANNER_ADMIN_TOKEN", TOKEN)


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


def test_auth_required(client):
    assert client.get("/api/admin/ai/rules").status_code == 401
    assert client.get("/api/admin/ai/skills").status_code == 401


def test_list_rules_corpus_is_large(client):
    r = client.get("/api/admin/ai/rules?limit=5", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    # master_rules (~2038) + ASVS — the "few rules?" corpus is actually big.
    assert body["total"] > 2000
    assert len(body["items"]) == 5
    item = body["items"][0]
    assert item["source"] and item["rule_id"]
    # list items omit the heavy description
    assert "description" not in item


def test_list_rules_filter_by_source_and_pagination(client):
    r = client.get("/api/admin/ai/rules?source=asvs&limit=10", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] > 0
    assert all(i["source"] == "asvs" for i in body["items"])
    # offset advances
    r2 = client.get(
        "/api/admin/ai/rules?source=asvs&limit=10&offset=10", headers=HEADERS
    )
    assert r2.json()["items"][0]["rule_id"] != body["items"][0]["rule_id"]


def test_rule_detail_and_404(client):
    lst = client.get("/api/admin/ai/rules?source=asvs&limit=1", headers=HEADERS).json()
    it = lst["items"][0]
    r = client.get(
        f"/api/admin/ai/rules/{it['source']}/{it['rule_id']}", headers=HEADERS
    )
    assert r.status_code == 200
    assert "description" in r.json()
    assert r.json()["rule_id"] == it["rule_id"]

    assert client.get(
        "/api/admin/ai/rules/master_rules/NO-SUCH-RULE", headers=HEADERS
    ).status_code == 404


def test_list_skills_and_detail(client):
    r = client.get("/api/admin/ai/skills?limit=5", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] > 100          # ~159 vendored skills
    it = body["items"][0]
    assert it["skill_id"]
    assert "body" not in it             # list omits heavy body

    d = client.get(f"/api/admin/ai/skills/{it['skill_id']}", headers=HEADERS)
    assert d.status_code == 200
    assert "body" in d.json()

    assert client.get(
        "/api/admin/ai/skills/no-such-skill", headers=HEADERS
    ).status_code == 404
