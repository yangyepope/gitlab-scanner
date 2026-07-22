"""Tests for the admin config + cost-stats endpoints (FEAT-008 / FEAT-009)."""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import settings
from app.db import Base, ScanRunRow, make_sqlite_engine
from app.db.models import ScanEngineRunRow
from app.main import create_app
from app.services.manifest import ServiceGroupManifest


ADMIN_TOKEN = "test-admin-token-xyz"
HEADERS = {"X-Admin-Token": ADMIN_TOKEN}


@pytest.fixture(autouse=True)
def _set_admin_token(monkeypatch):
    monkeypatch.setattr(settings, "SCANNER_ADMIN_TOKEN", ADMIN_TOKEN)


@pytest.fixture(autouse=True)
def _restore_settings():
    keys = ["SEMGREP_TIMEOUT_SECONDS", "AI_ENGINE_VERIFY", "LOG_LEVEL"]
    snap = {k: getattr(settings, k) for k in keys}
    yield
    for k, v in snap.items():
        setattr(settings, k, v)


@pytest.fixture
async def app_and_factory():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    # Seed a scan_run + per-engine cost rows for cost-stats.
    async with factory() as s:
        now = datetime.now()
        run = ScanRunRow(
            service_name="svc-a", sha="abc", started_at=now, finished_at=now,
            status="completed", engines_completed=["ai_sonnet"],
            phases_completed={}, resume_count=0,
        )
        s.add(run)
        await s.flush()
        s.add_all([
            ScanEngineRunRow(
                scan_run_id=run.id, engine_name="ai_sonnet",
                elapsed_seconds=12.5, findings_count=3,
                input_tokens=1000, output_tokens=200, model="claude-sonnet",
                status="ok", finished_at=now,
            ),
            ScanEngineRunRow(
                scan_run_id=run.id, engine_name="semgrep",
                elapsed_seconds=4.0, findings_count=5,
                input_tokens=None, output_tokens=None, model=None,
                status="ok", finished_at=now,
            ),
        ])
        await s.commit()

    manifest = ServiceGroupManifest()
    app = create_app(scanner=lambda sc: None, webhook_secret=None, manifest=manifest)
    app.state.session_factory = factory
    # Track invalidate calls
    app.state._invalidated = []
    app.state.invalidate_scanner = lambda: app.state._invalidated.append(True)
    yield app, factory
    await engine.dispose()


@pytest.fixture
def client(app_and_factory) -> TestClient:
    return TestClient(app_and_factory[0])


# ── /admin/config ─────────────────────────────────────────────────────


def test_get_config_lists_fields(client: TestClient) -> None:
    r = client.get("/api/admin/config", headers=HEADERS)
    assert r.status_code == 200
    items = {i["key"]: i for i in r.json()["items"]}
    assert "GITLAB_ACCESS_TOKEN" in items
    assert items["SEMGREP_TIMEOUT_SECONDS"]["category"] == "engines"
    assert items["LOG_LEVEL"]["requires_restart"] is True


def test_put_config_applies_and_invalidates(client, app_and_factory) -> None:
    app = app_and_factory[0]
    r = client.put(
        "/api/admin/config",
        headers=HEADERS,
        json={"updates": {"SEMGREP_TIMEOUT_SECONDS": 199, "AI_ENGINE_VERIFY": True}},
    )
    assert r.status_code == 200
    body = r.json()
    assert set(body["updated"]) == {"SEMGREP_TIMEOUT_SECONDS", "AI_ENGINE_VERIFY"}
    assert body["requires_restart"] == []
    # Applied to the live singleton
    assert settings.SEMGREP_TIMEOUT_SECONDS == 199
    assert settings.AI_ENGINE_VERIFY is True
    # Scanner invalidated so next scan rebuilds engines
    assert app.state._invalidated == [True]
    # Reflected on GET
    g = client.get("/api/admin/config", headers=HEADERS)
    items = {i["key"]: i for i in g.json()["items"]}
    assert items["SEMGREP_TIMEOUT_SECONDS"]["value"] == 199
    assert items["SEMGREP_TIMEOUT_SECONDS"]["is_overridden"] is True


def test_put_config_reports_restart(client: TestClient) -> None:
    r = client.put(
        "/api/admin/config", headers=HEADERS,
        json={"updates": {"LOG_LEVEL": "DEBUG"}},
    )
    assert r.status_code == 200
    assert r.json()["requires_restart"] == ["LOG_LEVEL"]


def test_put_config_rejects_invalid(client: TestClient) -> None:
    # ge=10 constraint on SEMGREP_TIMEOUT_SECONDS
    r = client.put(
        "/api/admin/config", headers=HEADERS,
        json={"updates": {"SEMGREP_TIMEOUT_SECONDS": 1}},
    )
    assert r.status_code == 400


def test_put_config_rejects_unknown_key(client: TestClient) -> None:
    r = client.put(
        "/api/admin/config", headers=HEADERS,
        json={"updates": {"BOGUS": 1}},
    )
    assert r.status_code == 400


def test_delete_config(client: TestClient) -> None:
    client.put(
        "/api/admin/config", headers=HEADERS,
        json={"updates": {"SEMGREP_TIMEOUT_SECONDS": 155}},
    )
    r = client.delete("/api/admin/config/SEMGREP_TIMEOUT_SECONDS", headers=HEADERS)
    assert r.status_code == 204
    # 404 on second delete (no override anymore)
    r2 = client.delete("/api/admin/config/SEMGREP_TIMEOUT_SECONDS", headers=HEADERS)
    assert r2.status_code == 404


# ── /admin/cost-stats ───────────────────────────────────────────────────


def test_cost_stats_aggregates(client: TestClient) -> None:
    r = client.get("/api/admin/cost-stats", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["total_input_tokens"] == 1000
    assert body["total_output_tokens"] == 200
    assert body["total_tokens"] == 1200
    by_engine = {e["engine"]: e for e in body["by_engine"]}
    assert by_engine["ai_sonnet"]["total_tokens"] == 1200
    assert by_engine["ai_sonnet"]["findings"] == 3
    assert by_engine["semgrep"]["input_tokens"] == 0
    assert by_engine["semgrep"]["elapsed_seconds"] == 4.0


def test_cost_stats_service_filter(client: TestClient) -> None:
    r = client.get("/api/admin/cost-stats?service=nonexistent", headers=HEADERS)
    assert r.status_code == 200
    assert r.json()["total_tokens"] == 0


def test_cost_stats_days_filter_excludes_old(client, app_and_factory) -> None:
    # Everything seeded "now"; a 1-day window still includes it.
    r = client.get("/api/admin/cost-stats?days=1", headers=HEADERS)
    assert r.json()["total_tokens"] == 1200


# ── /admin/cost-stats by_service + /admin/cost-runs (三级下钻) ────────────


async def _seed_second_run(factory) -> int:
    """再种一次不同服务、更早开始的扫描,便于测试 by_service 与 cost-runs
    的分组、倒序、过滤。返回新 run 的 id。"""
    async with factory() as s:
        earlier = datetime.now() - timedelta(hours=2)
        run = ScanRunRow(
            service_name="svc-b", sha="def", started_at=earlier,
            finished_at=earlier, status="completed",
            engines_completed=["ai_opus"], phases_completed={}, resume_count=0,
        )
        s.add(run)
        await s.flush()
        s.add(ScanEngineRunRow(
            scan_run_id=run.id, engine_name="ai_opus",
            elapsed_seconds=30.0, findings_count=2,
            input_tokens=500, output_tokens=100, model="claude-opus",
            status="ok", finished_at=earlier,
        ))
        await s.commit()
        return run.id


def test_cost_stats_by_service(client: TestClient) -> None:
    # 仅基础 fixture(svc-a:2 引擎行,同一次扫描)。
    body = client.get("/api/admin/cost-stats", headers=HEADERS).json()
    by_service = {s["service"]: s for s in body["by_service"]}
    assert by_service["svc-a"]["total_tokens"] == 1200
    # runs 去重:两条 engine 行属同一次扫描 → 只算 1 次
    assert by_service["svc-a"]["runs"] == 1
    # findings 跨引擎相加:3 + 5
    assert by_service["svc-a"]["findings"] == 8
    assert by_service["svc-a"]["last_run_at"] is not None


async def test_cost_runs_groups_by_run(client, app_and_factory) -> None:
    _, factory = app_and_factory
    await _seed_second_run(factory)

    body = client.get("/api/admin/cost-runs", headers=HEADERS).json()
    # 两次扫描各一条,按 started_at 倒序:svc-a(now)在前,svc-b(2h前)在后
    assert [r["service"] for r in body] == ["svc-a", "svc-b"]

    a = body[0]
    assert a["total_tokens"] == 1200
    assert a["findings"] == 8            # 3 + 5,跨引擎汇总
    assert {e["engine"] for e in a["by_engine"]} == {"ai_sonnet", "semgrep"}

    b = body[1]
    assert b["service"] == "svc-b"
    assert b["total_tokens"] == 600
    assert len(b["by_engine"]) == 1
    assert b["by_engine"][0]["model"] == "claude-opus"


async def test_cost_runs_service_filter_and_limit(client, app_and_factory) -> None:
    _, factory = app_and_factory
    await _seed_second_run(factory)

    # service 过滤:只回 svc-b
    only_b = client.get("/api/admin/cost-runs?service=svc-b", headers=HEADERS).json()
    assert [r["service"] for r in only_b] == ["svc-b"]

    # limit=1:只回最新一条(svc-a)
    top1 = client.get("/api/admin/cost-runs?limit=1", headers=HEADERS).json()
    assert len(top1) == 1
    assert top1[0]["service"] == "svc-a"
