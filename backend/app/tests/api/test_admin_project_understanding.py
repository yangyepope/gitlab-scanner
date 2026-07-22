"""Tests for project-understanding endpoints (FEAT-022 phase D):
interface profile edit + service profile CRUD + ai-context preview.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import settings
from app.db import Base, make_sqlite_engine
from app.db.models import FindingRow, ServiceInterfaceRow
from app.main import create_app
from app.services.manifest import ServiceGroupManifest

TOKEN = "test-admin-token-pu"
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
    async with factory() as s:
        s.add(ServiceInterfaceRow(
            service_name="tap", http_method="POST",
            path="/api/pay/charge", handler="x.PayController.charge",
            extracted_at=datetime.now(),
        ))
        await s.commit()
    app = create_app(
        scanner=lambda sc: None,
        webhook_secret=None,
        manifest=ServiceGroupManifest(groups=[]),
    )
    app.state.session_factory = factory
    yield app, factory


@pytest.fixture
def client(app_and_factory) -> TestClient:
    return TestClient(app_and_factory[0])


def _iface_id(client) -> int:
    r = client.get("/api/admin/services/tap/interfaces", headers=HEADERS)
    return r.json()[0]["id"]


def test_auth_required(client):
    assert client.get("/api/admin/services/tap/profile").status_code == 401


def test_edit_interface_locks_it(client):
    iid = _iface_id(client)
    r = client.put(
        f"/api/admin/interfaces/{iid}",
        json={"risk_level": "P0", "business_summary": "charge card",
              "updated_by": "op"},
        headers=HEADERS,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["risk_level"] == "P0"
    assert body["business_summary"] == "charge card"
    assert body["human_locked"] is True          # editing auto-locks

    # explicit unlock
    r2 = client.put(
        f"/api/admin/interfaces/{iid}", json={"human_locked": False},
        headers=HEADERS,
    )
    assert r2.json()["human_locked"] is False
    assert client.put(
        "/api/admin/interfaces/99999", json={"risk_level": "P0"}, headers=HEADERS
    ).status_code == 404


def test_service_profile_crud(client):
    # empty profile before set
    r = client.get("/api/admin/services/tap/profile", headers=HEADERS)
    assert r.status_code == 200
    assert r.json()["business_summary"] is None

    # upsert
    r = client.put(
        "/api/admin/services/tap/profile",
        json={"business_summary": "多租户计费服务", "description": "core billing",
              "updated_by": "op"},
        headers=HEADERS,
    )
    assert r.status_code == 200
    assert r.json()["business_summary"] == "多租户计费服务"

    # read back
    assert client.get(
        "/api/admin/services/tap/profile", headers=HEADERS
    ).json()["description"] == "core billing"

    # delete
    assert client.delete(
        "/api/admin/services/tap/profile", headers=HEADERS
    ).status_code == 204
    assert client.get(
        "/api/admin/services/tap/profile", headers=HEADERS
    ).json()["business_summary"] is None
    assert client.delete(
        "/api/admin/services/tap/profile", headers=HEADERS
    ).status_code == 404


def test_ai_context_preview_includes_profile_and_interfaces(client):
    client.put(
        "/api/admin/services/tap/profile",
        json={"business_summary": "PROFILE_MARKER_XYZ"},
        headers=HEADERS,
    )
    r = client.get("/api/admin/services/tap/ai-context", headers=HEADERS)
    assert r.status_code == 200
    ctx = r.json()["context"]
    assert "# Service Context: tap" in ctx
    assert "Service Profile" in ctx
    assert "PROFILE_MARKER_XYZ" in ctx        # operator profile folded in
    assert "/api/pay/charge" in ctx            # interfaces rendered


async def test_get_interface_with_findings_serializes(app_and_factory):
    """回归防线(BUG):get_interface 序列化关联 findings 时,FindingItem 必填的
    last_seen_scan_run_id 曾被漏传 → 任何「有 findings 的接口」详情页 500。
    这里造一个挂在接口上的 finding(last_seen_scan_run_id 留空,正是触发场景),
    断言 GET /interfaces/{id} 返回 200 且带出该 finding。"""
    app, factory = app_and_factory
    client = TestClient(app)
    iid = _iface_id(client)
    async with factory() as s:
        s.add(FindingRow(
            dedup_key="d1", service_name="tap", engine="ai_agentskills",
            rule_id="R1", severity="HIGH",
            first_seen_at=datetime.now(), last_seen_at=datetime.now(),
            interface_id=iid,
            # last_seen_scan_run_id 故意留 None —— 复现「字段缺失」的原始 bug 场景
        ))
        await s.commit()
    r = client.get(f"/api/admin/interfaces/{iid}", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["findings_count"] == 1
    assert body["findings"][0]["last_seen_scan_run_id"] is None
