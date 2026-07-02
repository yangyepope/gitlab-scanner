"""Tests for the admin REST API (task #180).

Exercise auth gate + each endpoint with an in-memory DB.
"""
from __future__ import annotations

from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import settings
from app.db import (
    AIPlanRunRow,
    Base,
    FindingRow,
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
                    language="java", framework="spring-boot"),
            Service(name="other-svc", repo_url="y.git",
                    language="python", framework="fastapi"),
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
