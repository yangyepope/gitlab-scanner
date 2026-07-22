"""Tests for the admin REST API (task #180).

Exercise auth gate + each endpoint with an in-memory DB.
"""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import settings
from app.db import (
    AIPlanRunRow,
    Base,
    FindingRow,
    FindingScanRunRow,
    FindingVerdictRow,
    ScanRunRow,
    make_sqlite_engine,
)
from app.main import create_app
from app.models import Service, ServiceGroup
from app.services.manifest import ServiceGroupManifest


ADMIN_TOKEN = "test-admin-token-xyz"
HEADERS = {"X-Admin-Token": ADMIN_TOKEN}


@pytest.fixture(autouse=True)
def _set_admin_token(monkeypatch):
    """Force a known admin token for tests + restore after."""
    monkeypatch.setattr(settings, "SCANNER_ADMIN_TOKEN", ADMIN_TOKEN)


@pytest.fixture
async def app_with_data():
    """Build a FastAPI app whose state has a populated in-memory DB."""
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    # Seed: 3 findings on 2 services, 1 scan_run
    async with factory() as s:
        now = datetime.now()
        s.add_all([
            FindingRow(
                dedup_key="aam-parent-ai/owasp_api02_broken_authentication/x-X.java-25",
                service_name="aam-parent",
                engine="ai_sonnet",
                rule_id="ai/owasp_api02_broken_authentication/default-inner-secret",
                severity="HIGH",
                file_path="X.java", line_number=25,
                message="default inner-secret accepted",
                cwe_id="CWE-287",
                first_seen_at=now, last_seen_at=now,
                first_seen_sha="abc", last_seen_sha="abc",
                status="open",
            ),
            FindingRow(
                dedup_key="aam-parent-ai/owasp_api01_bola/y-Y.java-42",
                service_name="aam-parent",
                engine="ai_sonnet",
                rule_id="ai/owasp_api01_bola/tenant-from-body",
                severity="MEDIUM",
                file_path="Y.java", line_number=42,
                message="tenantId from body",
                cwe_id="CWE-639",
                first_seen_at=now, last_seen_at=now,
                first_seen_sha="abc", last_seen_sha="abc",
                status="open",
            ),
            FindingRow(
                dedup_key="other-svc-trivy-z-pom.xml-1",
                service_name="other-svc",
                engine="trivy",
                rule_id="CVE-2024-12345",
                severity="CRITICAL",
                file_path="pom.xml", line_number=1,
                message="CVE in some lib",
                cwe_id="CWE-1035",
                cve_id="CVE-2024-12345",
                first_seen_at=now, last_seen_at=now,
                first_seen_sha="def", last_seen_sha="def",
                status="open",
            ),
            ScanRunRow(
                service_name="aam-parent",
                sha="abc",
                started_at=now,
                finished_at=now,
                status="completed",
                engines_completed=["SemgrepEngine", "AIEngine"],
                phases_completed={"knowledge": now.isoformat()},
                resume_count=0,
            ),
        ])
        await s.commit()

    manifest = ServiceGroupManifest(groups=[
        ServiceGroup(name="g", services=[
            Service(name="aam-parent", repo_url="x.git",
                    language="java", framework="spring-boot", project="default"),
            Service(name="other-svc", repo_url="y.git",
                    language="python", framework="fastapi", project="default"),
        ]),
    ])
    app = create_app(
        scanner=lambda sc: None,
        webhook_secret=None,
        manifest=manifest,
    )
    app.state.session_factory = factory
    yield app
    await engine.dispose()


@pytest.fixture
def client(app_with_data) -> TestClient:
    return TestClient(app_with_data)


@pytest.fixture
async def app_with_running_run():
    """App whose DB has one RUNNING scan run (with a heartbeat + one engine
    cost row) for the scan-run detail endpoint (FEAT-011)."""
    from app.db.models import ScanEngineRunRow

    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    async with factory() as s:
        now = datetime.now()
        run = ScanRunRow(
            service_name="aam-parent",
            sha="live1",
            started_at=now,
            status="running",
            current_stage="engine:CodeQLEngine",
            current_stage_started_at=now - timedelta(seconds=90),
            last_heartbeat=now,
            engines_completed=["SemgrepEngine"],
            phases_completed={"knowledge": now.isoformat()},
            resume_count=0,
        )
        s.add(run)
        await s.flush()
        run_id = run.id
        s.add(ScanEngineRunRow(
            scan_run_id=run_id,
            engine_name="SemgrepEngine",
            elapsed_seconds=12.5,
            findings_count=3,
            status="ok",
            finished_at=now,
        ))
        await s.commit()

    manifest = ServiceGroupManifest(groups=[
        ServiceGroup(name="g", services=[
            Service(name="aam-parent", repo_url="x.git",
                    language="java", framework="spring-boot"),
        ]),
    ])
    app = create_app(scanner=lambda sc: None, webhook_secret=None,
                     manifest=manifest)
    app.state.session_factory = factory
    app.state._seeded_run_id = run_id
    yield app
    await engine.dispose()


# ── Auth gate ─────────────────────────────────────────────────────────


def test_admin_endpoint_requires_token(client: TestClient) -> None:
    r = client.get("/api/admin/findings")
    assert r.status_code == 401


def test_admin_endpoint_rejects_wrong_token(client: TestClient) -> None:
    r = client.get("/api/admin/findings", headers={"X-Admin-Token": "wrong"})
    assert r.status_code == 401


def test_admin_returns_503_when_token_unconfigured(
    app_with_data, monkeypatch,
) -> None:
    monkeypatch.setattr(settings, "SCANNER_ADMIN_TOKEN", None)
    c = TestClient(app_with_data)
    r = c.get("/api/admin/findings", headers=HEADERS)
    assert r.status_code == 503


# ── List findings ────────────────────────────────────────────────────


def test_list_findings_returns_all(client: TestClient) -> None:
    r = client.get("/api/admin/findings", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 3
    assert len(body["items"]) == 3


def test_list_findings_filter_by_service(client: TestClient) -> None:
    r = client.get(
        "/api/admin/findings?service=aam-parent", headers=HEADERS,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 2
    for it in body["items"]:
        assert it["service_name"] == "aam-parent"


def test_list_findings_filter_by_severity(client: TestClient) -> None:
    r = client.get(
        "/api/admin/findings?severity=CRITICAL", headers=HEADERS,
    )
    body = r.json()
    assert body["total"] == 1
    assert body["items"][0]["severity"] == "CRITICAL"


def test_list_findings_filter_by_engine(client: TestClient) -> None:
    r = client.get("/api/admin/findings?engine=trivy", headers=HEADERS)
    body = r.json()
    assert body["total"] == 1
    assert body["items"][0]["engine"] == "trivy"


def test_list_findings_filter_by_rule_prefix(client: TestClient) -> None:
    r = client.get(
        "/api/admin/findings?rule_prefix=ai/owasp_api02",
        headers=HEADERS,
    )
    body = r.json()
    assert body["total"] == 1


def test_list_findings_pagination(client: TestClient) -> None:
    r = client.get(
        "/api/admin/findings?limit=2&offset=0", headers=HEADERS,
    )
    body = r.json()
    assert body["total"] == 3
    assert len(body["items"]) == 2
    assert body["limit"] == 2 and body["offset"] == 0


# ── Get + triage one finding ─────────────────────────────────────────


def test_get_finding_detail(client: TestClient) -> None:
    r = client.get("/api/admin/findings/1", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == 1
    assert body["severity"] == "HIGH"


def test_get_finding_404(client: TestClient) -> None:
    r = client.get("/api/admin/findings/999", headers=HEADERS)
    assert r.status_code == 404


def test_triage_mark_fp(client: TestClient) -> None:
    r = client.post(
        "/api/admin/findings/2/triage",
        headers=HEADERS,
        json={"action": "fp", "reason": "single-admin model",
              "by": "alice"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["new_status"] == "closed"
    assert body["new_closed_reason"] == "fp"
    # Verify the finding is now in the FP-only list
    r2 = client.get(
        "/api/admin/findings?status=closed", headers=HEADERS,
    )
    fp_ids = [it["id"] for it in r2.json()["items"]
              if it["closed_reason"] == "fp"]
    assert 2 in fp_ids


def test_triage_reopen(client: TestClient) -> None:
    client.post("/api/admin/findings/2/triage",
                headers=HEADERS,
                json={"action": "fp", "reason": "..."})
    r = client.post("/api/admin/findings/2/triage",
                    headers=HEADERS,
                    json={"action": "reopen"})
    assert r.json()["new_status"] == "open"


def test_triage_invalid_action_rejected(client: TestClient) -> None:
    r = client.post(
        "/api/admin/findings/1/triage",
        headers=HEADERS,
        json={"action": "definitely_not_valid"},
    )
    assert r.status_code == 422


def test_triage_404_for_missing_finding(client: TestClient) -> None:
    r = client.post(
        "/api/admin/findings/999/triage",
        headers=HEADERS,
        json={"action": "fp"},
    )
    assert r.status_code == 404


# ── Services ─────────────────────────────────────────────────────────


def test_list_services_with_counts(client: TestClient) -> None:
    r = client.get("/api/admin/services", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    names = {s["name"]: s for s in body}
    assert names["aam-parent"]["open_findings"] == 2
    assert names["other-svc"]["open_findings"] == 1
    assert names["aam-parent"]["last_scan_status"] == "completed"
    assert names["other-svc"]["last_scan_at"] is None


def test_list_scan_runs(client: TestClient) -> None:
    r = client.get(
        "/api/admin/services/aam-parent/scan-runs", headers=HEADERS,
    )
    body = r.json()
    assert len(body) == 1
    assert body[0]["sha"] == "abc"
    assert "SemgrepEngine" in body[0]["engines_completed"]
    # FEAT-011 fields present (nullable) on the list item too
    assert "current_stage" in body[0]
    assert "last_heartbeat" in body[0]


def test_get_scan_run_detail(app_with_running_run) -> None:
    """Detail endpoint returns run header + current_stage + by_engine +
    heartbeat liveness (FEAT-011)."""
    run_id = app_with_running_run.state._seeded_run_id
    c = TestClient(app_with_running_run)
    r = c.get(
        f"/api/admin/services/aam-parent/scan-runs/{run_id}", headers=HEADERS,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == run_id
    assert body["status"] == "running"
    assert body["current_stage"] == "engine:CodeQLEngine"
    assert body["seconds_since_heartbeat"] is not None
    # Elapsed time on the in-flight engine (~90s, seeded above) — the live
    # timer the console needs for a long-running engine like ai_sonnet.
    assert body["current_stage_elapsed_seconds"] >= 90.0
    # Authoritative checklist: running at engine_scan → earlier stages done,
    # engine_scan running, corroboration/finding_review pending. No phantom ✓.
    stages = {s["key"]: s["status"] for s in body["stages"]}
    assert stages["risk_classification"] == "done"
    assert stages["engine_scan"] == "running"
    assert stages["corroboration"] == "pending"
    assert stages["finding_review"] == "pending"
    assert body["findings_count"] == 3
    assert len(body["by_engine"]) == 1
    assert body["by_engine"][0]["engine"] == "SemgrepEngine"
    assert body["by_engine"][0]["findings"] == 3
    # distinct_findings 字段存在;此 fixture 未 seed finding_scan_runs 观测行,
    # 故去重口径为 None(前端渲染为 —)。
    assert body["by_engine"][0]["distinct_findings"] is None


@pytest.fixture
async def app_with_dedup_run():
    """App whose DB has one COMPLETED run where engines' 原始产出(findings_count)
    与去重后 distinct(finding_scan_runs 观测)故意不同,用于验证 FEAT-011 的
    「发现(原始/去重)」两口径 + 工具引擎类名→短名映射。"""
    from app.db.models import ScanEngineRunRow

    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    async with factory() as s:
        now = datetime.now()
        run = ScanRunRow(
            service_name="aam-parent", sha="dd1", started_at=now,
            finished_at=now, status="completed", resume_count=0,
        )
        s.add(run)
        await s.flush()
        run_id = run.id
        # 逐引擎明细行:ai_sonnet 原始 15、TrivyEngine(类名)原始 5、
        # finding_review 伪引擎(无对应 finding)。
        s.add_all([
            ScanEngineRunRow(scan_run_id=run_id, engine_name="ai_sonnet",
                             elapsed_seconds=319.0, findings_count=15,
                             status="ok", finished_at=now),
            ScanEngineRunRow(scan_run_id=run_id, engine_name="TrivyEngine",
                             elapsed_seconds=128.0, findings_count=5,
                             status="ok", finished_at=now),
            ScanEngineRunRow(scan_run_id=run_id, engine_name="finding_review",
                             elapsed_seconds=33.0, findings_count=2,
                             status="ok", finished_at=now),
        ])
        # 落库去重后:ai_sonnet 只 1 条 distinct,trivy 2 条 distinct。
        f_ai = FindingRow(
            dedup_key="aam-parent|ai_sonnet|ai/x/tenant-delete|C.java|73",
            service_name="aam-parent", engine="ai_sonnet",
            rule_id="ai/x/tenant-delete", severity="MEDIUM",
            file_path="C.java", line_number=73, message="m",
            first_seen_at=now, last_seen_at=now,
            first_seen_sha="dd1", last_seen_sha="dd1", status="open",
        )
        f_t1 = FindingRow(
            dedup_key="aam-parent|trivy|CVE-1|pom.xml|1",
            service_name="aam-parent", engine="trivy", rule_id="CVE-1",
            severity="HIGH", file_path="pom.xml", line_number=1, message="m",
            first_seen_at=now, last_seen_at=now,
            first_seen_sha="dd1", last_seen_sha="dd1", status="open",
        )
        f_t2 = FindingRow(
            dedup_key="aam-parent|trivy|CVE-2|pom.xml|2",
            service_name="aam-parent", engine="trivy", rule_id="CVE-2",
            severity="HIGH", file_path="pom.xml", line_number=2, message="m",
            first_seen_at=now, last_seen_at=now,
            first_seen_sha="dd1", last_seen_sha="dd1", status="open",
        )
        s.add_all([f_ai, f_t1, f_t2])
        await s.flush()
        s.add_all([
            FindingScanRunRow(finding_id=f_ai.id, scan_run_id=run_id, observed_at=now),
            FindingScanRunRow(finding_id=f_t1.id, scan_run_id=run_id, observed_at=now),
            FindingScanRunRow(finding_id=f_t2.id, scan_run_id=run_id, observed_at=now),
        ])
        await s.commit()

    manifest = ServiceGroupManifest(groups=[
        ServiceGroup(name="g", services=[
            Service(name="aam-parent", repo_url="x.git",
                    language="java", framework="spring-boot"),
        ]),
    ])
    app = create_app(scanner=lambda sc: None, webhook_secret=None,
                     manifest=manifest)
    app.state.session_factory = factory
    app.state._seeded_run_id = run_id
    yield app
    await engine.dispose()


def test_get_scan_run_detail_distinct_vs_raw(app_with_dedup_run) -> None:
    """「发现(原始/去重)」两口径:findings=引擎原始产出(去重前),
    distinct_findings=finding_scan_runs 去重后 distinct(FEAT-011)。同时验证
    工具引擎类名(TrivyEngine)→短名(trivy)映射、伪引擎 distinct 为 None。"""
    run_id = app_with_dedup_run.state._seeded_run_id
    c = TestClient(app_with_dedup_run)
    r = c.get(
        f"/api/admin/services/aam-parent/scan-runs/{run_id}", headers=HEADERS,
    )
    assert r.status_code == 200
    by_engine = {e["engine"]: e for e in r.json()["by_engine"]}
    # AI 引擎:engine_name 本身是短名,15 条原始命中去重后仅 1 条 distinct
    assert by_engine["ai_sonnet"]["findings"] == 15
    assert by_engine["ai_sonnet"]["distinct_findings"] == 1
    # 工具引擎:明细行 engine_name 是类名 TrivyEngine,但按短名 trivy 聚合 → 2
    assert by_engine["TrivyEngine"]["findings"] == 5
    assert by_engine["TrivyEngine"]["distinct_findings"] == 2
    # 伪引擎:无对应 finding.engine,distinct 为 None(前端渲染 —)
    assert by_engine["finding_review"]["distinct_findings"] is None


def test_engine_short_name_map_covers_tool_engines() -> None:
    """Tripwire:新增工具引擎若忘登记「类名→短名」映射,distinct 列会静默变空。
    以 engines 模块导出的全部 *Engine 类为真相源(排除 AIEngine — 其 engine_name
    本身即短名,走 .get(x, x) 恒等 fallback),断言都在映射里。"""
    import app.services.engines as eng
    from app.api.routes.admin import _ENGINE_SHORT_BY_RUN_NAME

    tool_engines = {
        name for name in eng.__all__
        if name.endswith("Engine") and name != "AIEngine"
    }
    missing = tool_engines - set(_ENGINE_SHORT_BY_RUN_NAME)
    assert not missing, f"工具引擎未登记短名映射: {missing}"


def test_get_scan_run_detail_404_wrong_service(client: TestClient) -> None:
    # run id 1 belongs to aam-parent; asking under other-svc → 404
    r = client.get(
        "/api/admin/services/other-svc/scan-runs/1", headers=HEADERS,
    )
    assert r.status_code == 404


# ── build_stage_statuses (progress checklist truth) ──────────────────


def test_stage_statuses_completed_all_done() -> None:
    from app.api.routes.admin import build_stage_statuses
    stages = build_stage_statuses("completed", None)
    assert all(s.status == "done" for s in stages)


def test_stage_statuses_timed_out_at_engine_no_phantom_checks() -> None:
    """The reported bug: a run stuck/reaped at ai_sonnet must NOT show the
    downstream stages as completed."""
    from app.api.routes.admin import build_stage_statuses
    by_key = {s.key: s.status for s in
              build_stage_statuses("timed_out", "engine:ai_sonnet")}
    assert by_key["source_fetch"] == "done"
    assert by_key["risk_classification"] == "done"
    assert by_key["engine_scan"] == "failed"        # died here
    assert by_key["corroboration"] == "pending"     # never reached
    assert by_key["finding_review"] == "pending"


def test_stage_statuses_running_marks_current() -> None:
    from app.api.routes.admin import build_stage_statuses
    by_key = {s.key: s.status for s in
              build_stage_statuses("running", "knowledge")}
    assert by_key["dependency_analysis"] == "done"
    assert by_key["knowledge"] == "running"
    assert by_key["risk_classification"] == "pending"


def test_stage_statuses_failed_unknown_stage_all_pending() -> None:
    from app.api.routes.admin import build_stage_statuses
    # No/unknown current_stage on a terminal row → can't claim anything done.
    assert all(s.status == "pending"
               for s in build_stage_statuses("failed", None))


def test_get_scan_run_detail_404_missing(client: TestClient) -> None:
    r = client.get(
        "/api/admin/services/aam-parent/scan-runs/999999", headers=HEADERS,
    )
    assert r.status_code == 404


# ── Source cache (FEAT-012) ──────────────────────────────────────────


def test_source_cache_list_and_evict(app_with_data, monkeypatch, tmp_path) -> None:
    from app.services.source import repo_cache_hash

    # aam-parent's repo_url in the test manifest is "x.git".
    monkeypatch.setattr(settings, "CACHE_DIR", str(tmp_path))
    sha_dir = tmp_path / "repos" / repo_cache_hash("x.git") / "deadbeef"
    (sha_dir / "src").mkdir(parents=True)
    (sha_dir / "src" / "A.java").write_text("class A {}")
    (sha_dir / ".ready").touch()

    c = TestClient(app_with_data)
    r = c.get("/api/admin/services/aam-parent/source-cache", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert len(body) == 1
    assert body[0]["sha"] == "deadbeef"
    assert body[0]["ready"] is True and body[0]["size_bytes"] > 0

    # Evict → cache dir gone + resume state cleared (none here → zeros).
    d = c.delete(
        "/api/admin/services/aam-parent/source-cache/deadbeef", headers=HEADERS,
    )
    assert d.status_code == 200
    assert d.json()["cache_deleted"] is True
    assert not sha_dir.exists()
    # now empty
    r2 = c.get("/api/admin/services/aam-parent/source-cache", headers=HEADERS)
    assert r2.json() == []


def test_source_cache_unknown_service_404(client: TestClient) -> None:
    r = client.get("/api/admin/services/nope/source-cache", headers=HEADERS)
    assert r.status_code == 404


# ── Stats ────────────────────────────────────────────────────────────


def test_stats(client: TestClient) -> None:
    r = client.get("/api/admin/stats", headers=HEADERS)
    body = r.json()
    assert body["total_findings"] == 3
    assert body["by_severity"]["HIGH"] == 1
    assert body["by_severity"]["MEDIUM"] == 1
    assert body["by_severity"]["CRITICAL"] == 1
    assert body["by_engine"]["ai_sonnet"] == 2
    assert body["by_engine"]["trivy"] == 1
    assert body["by_status"]["open"] == 3
    assert body["services_count"] == 2
    assert body["last_scan_at"] is not None


# ── Trigger scan ─────────────────────────────────────────────────────


def test_trigger_scan_accepted(client: TestClient) -> None:
    r = client.post(
        "/api/admin/scan",
        headers=HEADERS,
        json={"service": "aam-parent", "ref": "main"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["accepted"] is True
    assert body["service"] == "aam-parent"
    assert body["task_id"]   # non-empty


def test_trigger_scan_threads_review_flag(app_with_data, client: TestClient) -> None:
    """DISC-002: the admin /scan `review` flag must thread onto the
    ServiceChange so the per-scan override reaches RealScanner."""
    r = client.post(
        "/api/admin/scan",
        headers=HEADERS,
        json={"service": "aam-parent", "ref": "main", "review": True},
    )
    assert r.status_code == 200
    submitted = app_with_data.state.coordinator._history[-1].service_change
    assert submitted.review_findings is True


def test_trigger_scan_review_defaults_none(app_with_data, client: TestClient) -> None:
    # Omitted → None → RealScanner falls back to global AI_FINDING_REVIEW_ENABLED.
    r = client.post(
        "/api/admin/scan",
        headers=HEADERS,
        json={"service": "aam-parent", "ref": "main"},
    )
    assert r.status_code == 200
    submitted = app_with_data.state.coordinator._history[-1].service_change
    assert submitted.review_findings is None


async def test_trigger_scan_ref_falls_back_to_manifest() -> None:
    """No ref in the request → the service's manifest-configured branch is
    used (not a hardcoded 'main'). Regression: sts is configured ref=dev."""
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    manifest = ServiceGroupManifest(groups=[
        ServiceGroup(name="g", services=[
            Service(name="sts", repo_url="http://x/sts.git", ref="dev",
                    language="java", framework="spring-boot"),
        ]),
    ])
    app = create_app(scanner=lambda sc: None, webhook_secret=None,
                     manifest=manifest)
    app.state.session_factory = factory
    try:
        c = TestClient(app)
        # No "ref" in body → should use manifest ref "dev".
        r = c.post("/api/admin/scan", headers=HEADERS, json={"service": "sts"})
        assert r.status_code == 200
        submitted = app.state.coordinator._history[-1].service_change
        assert submitted.event.ref == "dev"

        # Explicit ref overrides.
        r2 = c.post("/api/admin/scan", headers=HEADERS,
                    json={"service": "sts", "ref": "hotfix"})
        assert r2.status_code == 200
        assert app.state.coordinator._history[-1].service_change.event.ref == "hotfix"
    finally:
        await engine.dispose()


def test_trigger_scan_unknown_service(client: TestClient) -> None:
    r = client.post(
        "/api/admin/scan",
        headers=HEADERS,
        json={"service": "no-such-service"},
    )
    assert r.status_code == 404


async def test_trigger_scan_aborts_stale_running_rows(
    app_with_data, client: TestClient,
) -> None:
    """Operators pressing 'Scan now' must NOT collapse history onto a
    stuck running row. Pre-existing running rows for the same service
    get flipped to 'aborted' before dispatch, so scan_resume opens a
    fresh row and history retains both entries.
    """
    from datetime import datetime, timedelta

    # Plant a stuck running row (simulate a worker that crashed mid-scan)
    factory = app_with_data.state.session_factory
    async with factory() as s:
        s.add(ScanRunRow(
            service_name="aam-parent",
            sha="stuck-sha",
            started_at=datetime.now() - timedelta(hours=12),
            status="running",
            engines_completed=[],
            phases_completed={},
            resume_count=0,
        ))
        await s.commit()

    # Trigger a fresh scan via admin API
    r = client.post(
        "/api/admin/scan", headers=HEADERS,
        json={"service": "aam-parent"},
    )
    assert r.status_code == 200

    # The stuck row should now be marked 'aborted', NOT deleted.
    async with factory() as s:
        rows = (await s.execute(
            select(ScanRunRow)
            .where(ScanRunRow.service_name == "aam-parent")
            .order_by(ScanRunRow.id)
        )).scalars().all()
    statuses = [r.status for r in rows]
    # Pre-existing 'completed' row from the fixture + the stuck row
    # (now aborted). New row from coordinator may or may not appear
    # depending on test fakes — what matters is the stuck row got
    # demoted, not deleted.
    assert "aborted" in statuses
    aborted = [r for r in rows if r.status == "aborted"][0]
    assert aborted.sha == "stuck-sha"
    assert aborted.finished_at is not None


# ── Dashboard endpoints (#184) ───────────────────────────────────────


def test_stats_trend_returns_days_series(client: TestClient) -> None:
    r = client.get("/api/admin/stats/trend?days=7", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["days"] == 7
    assert len(body["points"]) == 7
    for it in body["points"]:
        assert {"date", "new", "closed", "open_running_total"}.issubset(it)
    # Last day should reflect the 3 seeded open findings
    assert body["points"][-1]["open_running_total"] >= 3


def test_stats_trend_rejects_bad_days(client: TestClient) -> None:
    r = client.get("/api/admin/stats/trend?days=0", headers=HEADERS)
    assert r.status_code == 422


def test_categories_by_engine(client: TestClient) -> None:
    r = client.get(
        "/api/admin/categories?dimension=engine", headers=HEADERS,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["dimension"] == "engine"
    by_key = {it["key"]: it for it in body["items"]}
    assert by_key["ai_sonnet"]["open"] == 2
    assert by_key["trivy"]["open"] == 1


def test_categories_filters_by_service(client: TestClient) -> None:
    r = client.get(
        "/api/admin/categories?dimension=engine&service=other-svc",
        headers=HEADERS,
    )
    body = r.json()
    keys = {it["key"] for it in body["items"]}
    assert keys == {"trivy"}


def test_categories_invalid_dimension(client: TestClient) -> None:
    r = client.get(
        "/api/admin/categories?dimension=bogus", headers=HEADERS,
    )
    assert r.status_code == 422


def test_verifier_stats_zero_when_no_ai_runs(client: TestClient) -> None:
    r = client.get("/api/admin/verifier-stats", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    # Seeded 2 ai_sonnet findings, neither has verifier metadata
    assert body["total_ai_findings"] == 2
    assert body["refuted_high"] == 0
    assert body["refuted_medium"] == 0
    assert body["refuted_low"] == 0
    assert body["confirmed"] == 0
    assert body["no_verifier"] == 2
    assert body["fp_suppression_rate"] == 0.0


async def test_finding_review_stats(app_with_data, client: TestClient) -> None:
    """DISC-002 / FEAT-004: post_process verdict aggregation."""
    factory = app_with_data.state.session_factory
    now = datetime.now()
    async with factory() as s:
        f_fp = FindingRow(
            dedup_key="aam-rev-fp", service_name="aam-parent", engine="semgrep",
            rule_id="r.fp", severity="HIGH", file_path="A.java", line_number=1,
            first_seen_at=now, last_seen_at=now, first_seen_sha="s", last_seen_sha="s",
            status="closed", closed_reason="ai_false_positive", closed_by="ai_review",
            closed_at=now,
        )
        f_tp = FindingRow(
            dedup_key="aam-rev-tp", service_name="aam-parent", engine="codeql",
            rule_id="r.tp", severity="MEDIUM", file_path="B.java", line_number=2,
            first_seen_at=now, last_seen_at=now, first_seen_sha="s", last_seen_sha="s",
            status="open",
        )
        s.add_all([f_fp, f_tp])
        await s.flush()
        s.add_all([
            FindingVerdictRow(finding_id=f_fp.id, verdict="false_positive",
                confidence="high", layer="post_process", is_current=True, created_at=now),
            FindingVerdictRow(finding_id=f_tp.id, verdict="true_positive",
                confidence="high", layer="post_process", is_current=True, created_at=now),
        ])
        await s.commit()

    r = client.get(
        "/api/admin/finding-review-stats?service=aam-parent", headers=HEADERS,
    )
    assert r.status_code == 200
    b = r.json()
    assert b["total_reviewed"] == 2
    assert b["false_positive"] == 1 and b["true_positive"] == 1
    assert b["auto_closed"] == 1
    assert b["fp_by_confidence"]["high"] == 1
    assert b["fp_rate"] == 0.5
    assert b["by_engine"]["semgrep"] == {"reviewed": 1, "fp": 1, "closed": 1}
    assert b["by_engine"]["codeql"]["reviewed"] == 1


async def test_findings_expose_current_verdict(app_with_data, client: TestClient) -> None:
    """P1 (DISC-003): list + detail must carry the current post_process
    verdict so the console can downweight medium/low-confidence FPs."""
    factory = app_with_data.state.session_factory
    now = datetime.now()
    async with factory() as s:
        s.add(FindingVerdictRow(
            finding_id=1, verdict="false_positive", confidence="medium",
            layer="post_process", reasoning="service-layer cleanup",
            is_current=True, created_at=now,
        ))
        await s.commit()

    # List: finding 1 has the verdict; finding 2 has none.
    body = client.get("/api/admin/findings", headers=HEADERS).json()
    by_id = {it["id"]: it for it in body["items"]}
    assert by_id[1]["current_verdict"] == {
        "verdict": "false_positive", "confidence": "medium",
        "layer": "post_process", "reasoning": "service-layer cleanup",
    }
    assert by_id[2]["current_verdict"] is None

    # Detail carries it too.
    detail = client.get("/api/admin/findings/1", headers=HEADERS).json()
    assert detail["current_verdict"]["confidence"] == "medium"


async def test_verifier_stats_reads_scan_verdicts_from_table(
    app_with_data, client: TestClient
) -> None:
    """verifier-stats now sources from finding_verdicts(layer='scan'),
    not raw_output['verifier']."""
    factory = app_with_data.state.session_factory
    now = datetime.now()
    async with factory() as s:
        # finding 1 (ai_sonnet): refuted low; finding 2 (ai_sonnet): confirmed.
        s.add_all([
            FindingVerdictRow(finding_id=1, verdict="false_positive",
                confidence="low", layer="scan", is_current=True, created_at=now),
            FindingVerdictRow(finding_id=2, verdict="true_positive",
                confidence="high", layer="scan", is_current=True, created_at=now),
        ])
        await s.commit()

    body = client.get("/api/admin/verifier-stats", headers=HEADERS).json()
    assert body["total_ai_findings"] == 2
    assert body["refuted_low"] == 1
    assert body["confirmed"] == 1
    assert body["no_verifier"] == 0


# ── recent_runs 过滤(FEAT:findings 只看最近 N 次扫描)──────────────


@pytest.fixture
async def app_with_run_history():
    """一个服务多次扫描,findings 分别最后出现在不同 run,外加一次「最新但失败、
    无产出」的 run,用于验证 recent_runs 按「真正产出过 finding 的扫描」计名额、
    失败/空扫不占位。"""
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    async with factory() as s:
        base = datetime(2026, 7, 1, 9, 0)
        # 4 个 run,started_at 递增 → r4 最新,r1 最旧
        runs = [
            ScanRunRow(
                service_name="svc", sha=f"sha{i}",
                started_at=base + timedelta(hours=i),
                finished_at=base + timedelta(hours=i),
                status="completed",
                engines_completed=[], phases_completed={}, resume_count=0,
            )
            for i in range(1, 5)
        ]
        s.add_all(runs)
        await s.flush()
        run_ids = [r.id for r in runs]  # [r1, r2, r3, r4]

        # 每个 run 各挂一条 finding,last_seen_scan_run_id 指向对应 run
        for idx, rid in enumerate(run_ids):
            s.add(FindingRow(
                dedup_key=f"svc-rule{idx}-F.java-{idx}",
                service_name="svc", engine="semgrep",
                rule_id=f"rule{idx}", severity="HIGH",
                file_path="F.java", line_number=idx,
                first_seen_at=base, last_seen_at=base,
                first_seen_sha=f"sha{idx+1}", last_seen_sha=f"sha{idx+1}",
                last_seen_scan_run_id=rid, status="open",
            ))
        # 再加一条从未关联任何 run 的历史行(last_seen_scan_run_id=NULL)
        s.add(FindingRow(
            dedup_key="svc-legacy-L.java-99",
            service_name="svc", engine="semgrep",
            rule_id="legacy", severity="LOW",
            file_path="L.java", line_number=99,
            first_seen_at=base, last_seen_at=base,
            first_seen_sha="old", last_seen_sha="old",
            last_seen_scan_run_id=None, status="open",
        ))
        # 最新一次扫描失败、无任何产出(不被任何 finding 引用)。它不应占用
        # 「最近 N 次」名额 —— 否则最近几次扫描一失败列表就空了。
        s.add(ScanRunRow(
            service_name="svc", sha="sha-failed",
            started_at=base + timedelta(hours=99),  # 最新
            finished_at=base + timedelta(hours=99),
            status="failed",
            engines_completed=[], phases_completed={}, resume_count=0,
        ))
        await s.commit()

    manifest = ServiceGroupManifest(groups=[
        ServiceGroup(name="g", services=[
            Service(name="svc", repo_url="x.git",
                    language="java", framework="spring-boot"),
        ]),
    ])
    app = create_app(scanner=lambda sc: None, webhook_secret=None,
                     manifest=manifest)
    app.state.session_factory = factory
    yield app
    await engine.dispose()


def test_recent_runs_keeps_only_last_n(app_with_run_history) -> None:
    client = TestClient(app_with_run_history)
    # 不带 recent_runs:全量 5 条(4 挂 run + 1 NULL)
    all_body = client.get(
        "/api/admin/findings?service=svc", headers=HEADERS,
    ).json()
    assert all_body["total"] == 5

    # recent_runs=3:名额只在「产出过 finding 的 run」{r1,r2,r3,r4} 里数,取最近
    # 3 个 → {r2,r3,r4}。最新那次失败空扫(sha-failed)不占名额 → 仍是 3 条。
    body = client.get(
        "/api/admin/findings?service=svc&recent_runs=3", headers=HEADERS,
    ).json()
    assert body["total"] == 3
    rules = {it["rule_id"] for it in body["items"]}
    assert rules == {"rule1", "rule2", "rule3"}  # idx 1,2,3 → r2,r3,r4
    assert "rule0" not in rules   # r1(最旧产出 run)被排除
    assert "legacy" not in rules  # NULL 行被排除

    # recent_runs=1:最近 1 个产出 run = r4 → 只有 rule3。失败的最新 run 不占位,
    # 否则这里会是 0(这正是选「按产出结果计名额」口径的意义)。
    body1 = client.get(
        "/api/admin/findings?service=svc&recent_runs=1", headers=HEADERS,
    ).json()
    assert body1["total"] == 1
    assert body1["items"][0]["rule_id"] == "rule3"


def test_recent_runs_ignored_without_service(app_with_run_history) -> None:
    client = TestClient(app_with_run_history)
    # 不给 service 时 recent_runs 忽略,行为等同全量
    body = client.get(
        "/api/admin/findings?recent_runs=1", headers=HEADERS,
    ).json()
    assert body["total"] == 5


# ── finding_scan_runs 观测:按扫描真实产出(scan_run_id 过滤 + finding-runs)──


@pytest.fixture
async def app_with_observations():
    """一个服务两次扫描,findings 通过 finding_scan_runs 观测表关联:
      - A 在 r1、r2 都被观测到(跨两次扫描,多重归属)
      - B 只在 r1 观测到(r2 未再命中)
      - C 只在 r2 观测到(r2 新增)
    用于验证 scan_run_id 精确过滤「该次产出」+ finding-runs 逐次计数。"""
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    async with factory() as s:
        base = datetime(2026, 7, 1, 9, 0)
        r1 = ScanRunRow(
            service_name="svc", sha="sha1", started_at=base,
            finished_at=base, status="completed",
            engines_completed=[], phases_completed={}, resume_count=0,
        )
        r2 = ScanRunRow(
            service_name="svc", sha="sha2",
            started_at=base + timedelta(hours=1),
            finished_at=base + timedelta(hours=1), status="completed",
            engines_completed=[], phases_completed={}, resume_count=0,
        )
        s.add_all([r1, r2])
        await s.flush()

        findings = {}
        for name, last_run in [("A", r2), ("B", r1), ("C", r2)]:
            f = FindingRow(
                dedup_key=f"svc-{name}",
                service_name="svc", engine="ai_sonnet",
                rule_id=f"ai/rule-{name}", severity="HIGH",
                file_path=f"{name}.java", line_number=1,
                first_seen_at=base, last_seen_at=base,
                first_seen_sha="sha1", last_seen_sha=last_run.sha,
                last_seen_scan_run_id=last_run.id, status="open",
            )
            s.add(f)
            findings[name] = f
        await s.flush()

        # 观测记录:A→{r1,r2}, B→{r1}, C→{r2}
        for f, runs in [
            (findings["A"], [r1, r2]),
            (findings["B"], [r1]),
            (findings["C"], [r2]),
        ]:
            for r in runs:
                s.add(FindingScanRunRow(
                    finding_id=f.id, scan_run_id=r.id, observed_at=base,
                ))
        await s.commit()
        run_ids = {"r1": r1.id, "r2": r2.id}

    manifest = ServiceGroupManifest(groups=[
        ServiceGroup(name="g", services=[
            Service(name="svc", repo_url="x.git",
                    language="java", framework="spring-boot"),
        ]),
    ])
    app = create_app(scanner=lambda sc: None, webhook_secret=None,
                     manifest=manifest)
    app.state.session_factory = factory
    app.state.run_ids = run_ids
    yield app
    await engine.dispose()


def test_scan_run_id_filters_to_that_runs_output(app_with_observations) -> None:
    client = TestClient(app_with_observations)
    r1 = app_with_observations.state.run_ids["r1"]
    r2 = app_with_observations.state.run_ids["r2"]

    # r1 真实产出 = {A, B}(A 跨两次也算 r1 产出过)
    body1 = client.get(
        f"/api/admin/findings?service=svc&scan_run_id={r1}", headers=HEADERS,
    ).json()
    assert {it["rule_id"] for it in body1["items"]} == {"ai/rule-A", "ai/rule-B"}

    # r2 真实产出 = {A, C}
    body2 = client.get(
        f"/api/admin/findings?service=svc&scan_run_id={r2}", headers=HEADERS,
    ).json()
    assert {it["rule_id"] for it in body2["items"]} == {"ai/rule-A", "ai/rule-C"}


def test_finding_runs_counts_per_scan(app_with_observations) -> None:
    client = TestClient(app_with_observations)
    r1 = app_with_observations.state.run_ids["r1"]
    r2 = app_with_observations.state.run_ids["r2"]

    runs = client.get(
        "/api/admin/services/svc/finding-runs?rule_prefix=ai/", headers=HEADERS,
    ).json()
    # 最新在前:r2(A,C)=2,r1(A,B)=2
    by_id = {r["scan_run_id"]: r["count"] for r in runs}
    assert by_id[r2] == 2
    assert by_id[r1] == 2
    assert runs[0]["scan_run_id"] == r2  # started_at 降序


@pytest.fixture
async def app_with_mixed_runs():
    """混合状态扫描,验证 finding-runs 新口径「有产出 OR 已完成」:
      - completed 有产出 / completed 零产出 / failed 有产出 / failed 零产出 / aborted 零产出。
    期望列出前三者(零产出 completed 计 0、有产出 failed 保留),排除后两者噪声。"""
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    async with factory() as s:
        base = datetime(2026, 7, 1, 9, 0)

        def mk(i: int, status: str) -> ScanRunRow:
            t = base + timedelta(hours=i)
            return ScanRunRow(
                service_name="svc", sha=f"sha{i}", started_at=t,
                finished_at=t, status=status,
                engines_completed=[], phases_completed={}, resume_count=0,
            )

        r_cok = mk(5, "completed")    # completed + 产出
        r_cempty = mk(6, "completed")  # completed + 零产出(最新)
        r_fok = mk(4, "failed")       # failed + 产出(失败前已写库,#30 型)
        r_fempty = mk(3, "failed")    # failed + 零产出 → 不列
        r_ab = mk(2, "aborted")       # aborted + 零产出 → 不列
        s.add_all([r_cok, r_cempty, r_fok, r_fempty, r_ab])
        await s.flush()

        fx = FindingRow(
            dedup_key="svc-X", service_name="svc", engine="ai_sonnet",
            rule_id="ai/rule-X", severity="HIGH", file_path="X.java",
            line_number=1, first_seen_at=base, last_seen_at=base,
            first_seen_sha="s", last_seen_sha="s", status="open",
        )
        fy = FindingRow(
            dedup_key="svc-Y", service_name="svc", engine="ai_sonnet",
            rule_id="ai/rule-Y", severity="HIGH", file_path="Y.java",
            line_number=2, first_seen_at=base, last_seen_at=base,
            first_seen_sha="s", last_seen_sha="s", status="open",
        )
        s.add_all([fx, fy])
        await s.flush()
        s.add_all([
            FindingScanRunRow(finding_id=fx.id, scan_run_id=r_cok.id, observed_at=base),
            FindingScanRunRow(finding_id=fy.id, scan_run_id=r_fok.id, observed_at=base),
        ])
        await s.commit()
        ids = {
            "cok": r_cok.id, "cempty": r_cempty.id, "fok": r_fok.id,
            "fempty": r_fempty.id, "ab": r_ab.id,
        }

    manifest = ServiceGroupManifest(groups=[
        ServiceGroup(name="g", services=[
            Service(name="svc", repo_url="x.git",
                    language="java", framework="spring-boot"),
        ]),
    ])
    app = create_app(scanner=lambda sc: None, webhook_secret=None,
                     manifest=manifest)
    app.state.session_factory = factory
    app.state.ids = ids
    yield app
    await engine.dispose()


def test_finding_runs_includes_completed_zero_and_failed_with_output(
    app_with_mixed_runs,
) -> None:
    """新口径:completed 零产出显示 0、failed 有产出保留、failed/aborted 零产出排除。
    同时验证 engine 筛选下沉到 LEFT JOIN 的 ON(否则 completed 零产出会被过滤掉)。"""
    client = TestClient(app_with_mixed_runs)
    ids = app_with_mixed_runs.state.ids
    runs = client.get(
        "/api/admin/services/svc/finding-runs?engine=ai_sonnet", headers=HEADERS,
    ).json()
    by_id = {r["scan_run_id"]: r["count"] for r in runs}
    assert by_id[ids["cok"]] == 1        # completed 有产出
    assert by_id[ids["cempty"]] == 0     # completed 零产出:显示 0(不再隐藏)
    assert by_id[ids["fok"]] == 1        # failed 但有产出:仍列出(#30 型)
    assert ids["fempty"] not in by_id    # failed 零产出:排除
    assert ids["ab"] not in by_id        # aborted 零产出:排除
    assert runs[0]["scan_run_id"] == ids["cempty"]  # started_at 降序,最新在前
