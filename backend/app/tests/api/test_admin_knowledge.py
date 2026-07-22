"""Tests for the service-knowledge CRUD admin endpoints (FEAT-018 phase C)."""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import settings
from app.db import Base, make_sqlite_engine
from app.db.models import ServiceKnowledgeDocRow
from app.main import create_app
from app.services.manifest import ServiceGroupManifest

TOKEN = "test-admin-token-kn"
HEADERS = {"X-Admin-Token": TOKEN}


@pytest.fixture(autouse=True)
def _token(monkeypatch):
    monkeypatch.setattr(settings, "SCANNER_ADMIN_TOKEN", TOKEN)


@pytest.fixture
async def app_and_factory():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    # Seed two docs on service 'tap': one ai_context (convention), one user_doc.
    async with factory() as s:
        now = datetime.now()
        s.add_all([
            ServiceKnowledgeDocRow(
                service_name="tap", sha="sha-1", doc_path="CLAUDE.md",
                content="routing service context", content_hash="h1",
                source="convention", classification="ai_context",
                human_edited=False, created_at=now,
            ),
            ServiceKnowledgeDocRow(
                service_name="tap", sha="sha-1", doc_path="docs/notes.md",
                content="internal notes", content_hash="h2",
                source="ai_detected", classification="user_doc",
                classification_reason="ui guide", human_edited=False,
                created_at=now,
            ),
        ])
        await s.commit()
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


def test_auth_required(client):
    assert client.get("/api/admin/services/tap/knowledge").status_code == 401


def test_list_and_fed_to_ai_flag(client):
    r = client.get("/api/admin/services/tap/knowledge", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 2
    by_path = {i["doc_path"]: i for i in body["items"]}
    assert by_path["CLAUDE.md"]["classification"] == "ai_context"
    assert by_path["CLAUDE.md"]["fed_to_ai"] is True
    assert by_path["docs/notes.md"]["classification"] == "user_doc"
    assert by_path["docs/notes.md"]["fed_to_ai"] is False
    # list items omit heavy content
    assert "content" not in by_path["CLAUDE.md"]


def test_list_filter_by_classification(client):
    r = client.get(
        "/api/admin/services/tap/knowledge?classification=user_doc",
        headers=HEADERS,
    )
    assert r.json()["total"] == 1
    assert r.json()["items"][0]["doc_path"] == "docs/notes.md"


def test_get_detail_has_content(client):
    lst = client.get("/api/admin/services/tap/knowledge", headers=HEADERS).json()
    doc_id = lst["items"][0]["id"]
    r = client.get(f"/api/admin/knowledge/{doc_id}", headers=HEADERS)
    assert r.status_code == 200
    assert "content" in r.json()
    assert client.get("/api/admin/knowledge/99999", headers=HEADERS).status_code == 404


def test_put_edit_sets_human_edited_and_reclassify(client):
    lst = client.get(
        "/api/admin/services/tap/knowledge?classification=user_doc",
        headers=HEADERS,
    ).json()
    doc_id = lst["items"][0]["id"]
    r = client.put(
        f"/api/admin/knowledge/{doc_id}",
        json={"content": "promoted to ai context", "classification": "ai_context"},
        headers=HEADERS,
    )
    assert r.status_code == 200
    d = r.json()
    assert d["classification"] == "ai_context"
    assert d["fed_to_ai"] is True
    assert d["human_edited"] is True
    assert d["content"] == "promoted to ai context"


def test_post_manual_doc_then_conflict(client):
    payload = {
        "sha": "sha-1",
        "doc_path": "docs/manual.md",
        "content": "operator-authored context",
        "classification": "ai_context",
    }
    r = client.post(
        "/api/admin/services/tap/knowledge", json=payload, headers=HEADERS,
    )
    assert r.status_code == 201
    assert r.json()["source"] == "manual"
    assert r.json()["human_edited"] is True
    # duplicate (service, sha, doc_path) → 409
    assert client.post(
        "/api/admin/services/tap/knowledge", json=payload, headers=HEADERS,
    ).status_code == 409


def test_delete_doc(client):
    lst = client.get("/api/admin/services/tap/knowledge", headers=HEADERS).json()
    doc_id = lst["items"][0]["id"]
    assert client.delete(
        f"/api/admin/knowledge/{doc_id}", headers=HEADERS
    ).status_code == 204
    assert client.get(
        f"/api/admin/knowledge/{doc_id}", headers=HEADERS
    ).status_code == 404
