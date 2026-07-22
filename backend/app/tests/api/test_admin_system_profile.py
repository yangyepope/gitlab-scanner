"""Admin API — system profile (系统画像) get / history / regenerate."""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import settings
from app.db import Base, make_sqlite_engine
from app.db.models import ServiceInterfaceRow, ServiceSystemProfileRow
from app.main import create_app
from app.models import Service, ServiceGroup
from app.services.manifest import ServiceGroupManifest

ADMIN_TOKEN = "test-admin-token-xyz"
HEADERS = {"X-Admin-Token": ADMIN_TOKEN}


@pytest.fixture(autouse=True)
def _set_admin_token(monkeypatch):
    monkeypatch.setattr(settings, "SCANNER_ADMIN_TOKEN", ADMIN_TOKEN)


@pytest.fixture
async def app_with_profile():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    async with factory() as s:
        now = datetime.now()
        s.add(ServiceInterfaceRow(
            service_name="svc", project="default", http_method="GET",
            path="/api/x", handler="x.C.get", risk_level="P1",
            extracted_at=now,
        ))
        # two profiled shas — newest is "new"
        s.add_all([
            ServiceSystemProfileRow(
                service_name="svc", project="default", sha="old",
                framework={"framework": "Spring Boot"}, surface={},
                flow={}, risks={}, narrative="old profile",
                generator_version="v1+aaa", generated_at=now - timedelta(hours=1),
            ),
            ServiceSystemProfileRow(
                service_name="svc", project="default", sha="new",
                framework={"framework": "Spring Boot", "framework_version": "3.1"},
                surface={"total_endpoints": 1}, flow={"key_flows": []},
                risks={"open_total": 0}, narrative="new profile",
                generator_version="v1+aaa", generated_at=now,
            ),
        ])
        await s.commit()

    manifest = ServiceGroupManifest(groups=[
        ServiceGroup(name="g", services=[
            Service(name="svc", repo_url="x.git", language="java",
                    framework="spring-boot", project="default"),
        ]),
    ])
    app = create_app(scanner=lambda sc: None, webhook_secret=None, manifest=manifest)
    app.state.session_factory = factory
    yield app
    await engine.dispose()


@pytest.fixture
def client(app_with_profile) -> TestClient:
    return TestClient(app_with_profile)


def test_get_latest_profile(client: TestClient) -> None:
    r = client.get("/api/admin/services/svc/system-profile", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["sha"] == "new"                 # latest by generated_at
    assert body["narrative"] == "new profile"
    assert body["framework"]["framework_version"] == "3.1"


def test_get_specific_sha(client: TestClient) -> None:
    r = client.get(
        "/api/admin/services/svc/system-profile",
        params={"sha": "old"}, headers=HEADERS,
    )
    assert r.status_code == 200
    assert r.json()["narrative"] == "old profile"


def test_get_missing_is_404(client: TestClient) -> None:
    r = client.get("/api/admin/services/ghost/system-profile", headers=HEADERS)
    assert r.status_code == 404


def test_history_newest_first(client: TestClient) -> None:
    r = client.get(
        "/api/admin/services/svc/system-profile/history", headers=HEADERS,
    )
    assert r.status_code == 200
    shas = [i["sha"] for i in r.json()["items"]]
    assert shas == ["new", "old"]


def test_auth_required(client: TestClient) -> None:
    r = client.get("/api/admin/services/svc/system-profile")  # no token
    assert r.status_code in (401, 403)


def test_regenerate_refreshes_latest(client: TestClient) -> None:
    # AI client unconfigured in tests → degraded narrative, no network.
    r = client.post(
        "/api/admin/services/svc/system-profile/regenerate", headers=HEADERS,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["sha"] == "new"                          # latest sha refreshed
    assert body["framework"]["framework_version"] == "3.1"  # reused, not re-derived
    assert body["surface"]["total_endpoints"] == 1       # aggregate recomputed
    assert "AI 合成不可用" in body["narrative"]
    # recon dimension is populated on regenerate (entry points from P1 interface).
    assert body["recon"]["entry_points"][0]["risk"] == "P1"


def test_regenerate_missing_is_404(client: TestClient) -> None:
    r = client.post(
        "/api/admin/services/ghost/system-profile/regenerate", headers=HEADERS,
    )
    assert r.status_code == 404
