"""Tests for DAST trigger + history admin endpoints (FEAT-035)."""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker

import app.api.routes.admin as admin_mod
from app.core.config import settings
from app.db import Base, ProjectRow, make_sqlite_engine
from app.db.models import DastRunRow, ServiceRecordRow
from app.main import create_app

TOKEN = "test-admin-token-dast"
HEADERS = {"X-Admin-Token": TOKEN}


@pytest.fixture(autouse=True)
def _token(monkeypatch):
    monkeypatch.setattr(settings, "SCANNER_ADMIN_TOKEN", TOKEN)
    monkeypatch.setattr(settings, "MANIFEST_PATH", None)


@pytest.fixture(autouse=True)
def _stub_background(monkeypatch):
    """Replace the real DAST run with a no-op so the fire-and-forget task
    doesn't race DB teardown; endpoint tests assert the HTTP contract only."""
    async def _noop(*a, **k):
        return 1
    monkeypatch.setattr(admin_mod, "run_dast_scan", _noop)


@pytest.fixture
async def factory():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    f = async_sessionmaker(engine, expire_on_commit=False)
    async with f() as s:
        now = datetime.now()
        s.add(ProjectRow(key="p1", name="P1", enabled=True, created_at=now))
        s.add(ServiceRecordRow(
            project="p1", group_name="g", name="svc",
            repo_url="http://git/x.git", dast_target_url="http://t.internal",
            created_at=now, updated_at=now,
        ))
        await s.commit()
    yield f
    await engine.dispose()


@pytest.fixture
def client(factory):
    app = create_app(scanner=lambda sc: None, webhook_secret=None)
    app.state.session_factory = factory
    return TestClient(app)


# ── trigger ──────────────────────────────────────────────────────────


def test_trigger_accepted(client):
    r = client.post(
        "/api/admin/services/svc/dast-scan?project=p1", headers=HEADERS,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["accepted"] is True
    assert body["project"] == "p1"
    assert body["service"] == "svc"


def test_trigger_resolves_unique_name_without_project(client):
    r = client.post("/api/admin/services/svc/dast-scan", headers=HEADERS)
    assert r.status_code == 200
    assert r.json()["project"] == "p1"


def test_trigger_unknown_service_404(client):
    r = client.post("/api/admin/services/ghost/dast-scan", headers=HEADERS)
    assert r.status_code == 404


def test_trigger_ambiguous_name_400(client, factory):
    # Same service name in a second project → must disambiguate.
    import asyncio

    async def _seed():
        async with factory() as s:
            now = datetime.now()
            s.add(ServiceRecordRow(
                project="p2", group_name="g", name="svc",
                repo_url="http://git/x.git",
                dast_target_url="http://t2.internal",
                created_at=now, updated_at=now,
            ))
            await s.commit()
    asyncio.run(_seed())

    r = client.post("/api/admin/services/svc/dast-scan", headers=HEADERS)
    assert r.status_code == 400


def test_auth_required(client):
    assert client.post("/api/admin/services/svc/dast-scan").status_code == 401


# ── history ──────────────────────────────────────────────────────────


def test_list_dast_runs(client, factory):
    import asyncio

    async def _seed():
        async with factory() as s:
            now = datetime.now()
            s.add(DastRunRow(
                project="p1", service_name="svc",
                target_url="http://t.internal", status="completed",
                engines=[{"engine": "nuclei", "status": "ok", "findings": 3,
                          "elapsed_seconds": 1.2, "message": ""}],
                findings_total=3, triggered_by="admin",
                started_at=now, finished_at=now,
            ))
            s.add(DastRunRow(
                project="p1", service_name="svc", target_url=None,
                status="skipped", skip_reason="project_disabled",
                engines=[], findings_total=0, started_at=now, finished_at=now,
            ))
            await s.commit()
    asyncio.run(_seed())

    r = client.get("/api/admin/services/svc/dast-runs", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 2
    statuses = {it["status"] for it in body["items"]}
    assert statuses == {"completed", "skipped"}
    completed = next(it for it in body["items"] if it["status"] == "completed")
    assert completed["findings_total"] == 3
    assert completed["engines"][0]["engine"] == "nuclei"
