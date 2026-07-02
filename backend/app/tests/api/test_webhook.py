"""End-to-end tests for the FastAPI webhook handler."""
import asyncio

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.models import Service, ServiceChange, ServiceGroup
from app.services.manifest import ServiceGroupManifest

SECRET = "test-secret-123"
REPO_URL = "http://code.paraview.cn/aigs/middleground/sts.git"
MONO_URL = "http://code.paraview.cn/aigs/middleground/mono.git"


def _manifest_single_service() -> ServiceGroupManifest:
    return ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[Service(name="sts", repo_url=REPO_URL)])]
    )


def _manifest_monorepo() -> ServiceGroupManifest:
    return ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[
            Service(name="svc-a", repo_url=MONO_URL, path_in_repo="services/a"),
            Service(name="svc-b", repo_url=MONO_URL, path_in_repo="services/b"),
        ])]
    )


@pytest.fixture
def captured() -> list[ServiceChange]:
    return []


def _build_client(
    captured: list[ServiceChange],
    manifest: ServiceGroupManifest,
) -> TestClient:
    async def capture(sc: ServiceChange) -> None:
        captured.append(sc)
        await asyncio.sleep(0)

    app = create_app(scanner=capture, webhook_secret=SECRET, manifest=manifest)
    return TestClient(app)


def _push_payload(
    *, repo_url: str = REPO_URL, after: str, files: list[str], ref: str = "refs/heads/feature/login"
) -> dict:
    return {
        "object_kind": "push",
        "before": "abc1234567890abcdef1234567890abcdef12345",
        "after": after,
        "ref": ref,
        "user_username": "mchen",
        "user_name": "Mike Chen",
        "project": {"id": 15, "git_http_url": repo_url},
        "commits": [{"id": after, "added": files, "modified": [], "removed": []}],
    }


MR_PAYLOAD = {
    "object_kind": "merge_request",
    "user": {"username": "mchen", "name": "Mike Chen"},
    "project": {"id": 15, "git_http_url": REPO_URL},
    "object_attributes": {
        "iid": 42,
        "source_branch": "feature/login",
        "target_branch": "main",
        "action": "open",
        "state": "opened",
        "last_commit": {"id": "fff1234567890abcdef1234567890abcdef12345"},
    },
}


def test_healthz_reports_service_count(captured: list[ServiceChange]) -> None:
    client = _build_client(captured, _manifest_single_service())
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "services_loaded": 1}


def test_healthz_also_under_api_prefix(captured: list[ServiceChange]) -> None:
    """healthz is registered both at root and under /api."""
    client = _build_client(captured, _manifest_single_service())
    r = client.get("/api/healthz")
    assert r.status_code == 200


def test_push_for_multirepo_single_service(captured: list[ServiceChange]) -> None:
    client = _build_client(captured, _manifest_single_service())
    r = client.post(
        "/api/webhook",
        json=_push_payload(after="def56789aaaa", files=["src/Login.java"]),
        headers={"X-Gitlab-Token": SECRET},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "accepted"
    assert body["services_affected"] == 1
    assert body["tasks"][0]["service"] == "sts"
    assert len(captured) == 1


def test_push_for_monorepo_fans_out_to_multiple_services(
    captured: list[ServiceChange],
) -> None:
    client = _build_client(captured, _manifest_monorepo())
    r = client.post(
        "/api/webhook",
        json=_push_payload(
            repo_url=MONO_URL,
            after="111aaaa",
            files=[
                "services/a/Foo.java",
                "services/b/Bar.java",
                "README.md",
            ],
        ),
        headers={"X-Gitlab-Token": SECRET},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["services_affected"] == 2
    by_service = {sc.service.name: sc.scoped_files for sc in captured}
    assert by_service == {
        "svc-a": ["services/a/Foo.java"],
        "svc-b": ["services/b/Bar.java"],
    }


def test_push_for_unknown_repo_is_ignored(captured: list[ServiceChange]) -> None:
    client = _build_client(captured, _manifest_single_service())
    r = client.post(
        "/api/webhook",
        json=_push_payload(repo_url="http://other.example/unknown.git", after="zzz", files=["foo.py"]),
        headers={"X-Gitlab-Token": SECRET},
    )
    assert r.status_code == 200
    assert r.json()["status"] == "ignored"
    assert len(captured) == 0


def test_mr_event_deferred_pending_enrichment(captured: list[ServiceChange]) -> None:
    client = _build_client(captured, _manifest_single_service())
    r = client.post("/api/webhook", json=MR_PAYLOAD, headers={"X-Gitlab-Token": SECRET})
    assert r.status_code == 200
    assert r.json()["status"] == "deferred"
    assert len(captured) == 0


def test_invalid_token_rejected(captured: list[ServiceChange]) -> None:
    client = _build_client(captured, _manifest_single_service())
    r = client.post(
        "/api/webhook",
        json=_push_payload(after="aaa", files=["x.java"]),
        headers={"X-Gitlab-Token": "wrong"},
    )
    assert r.status_code == 403


def test_unsupported_event_silently_ignored(captured: list[ServiceChange]) -> None:
    client = _build_client(captured, _manifest_single_service())
    r = client.post(
        "/api/webhook",
        json={"object_kind": "issue"},
        headers={"X-Gitlab-Token": SECRET},
    )
    assert r.status_code == 200
    assert r.json()["status"] == "ignored"
    assert len(captured) == 0


def test_mr_approval_event_silently_ignored(captured: list[ServiceChange]) -> None:
    """Approval/unapproval MR events use object_kind=merge_request but don't
    represent a code change. Parser should classify them as unsupported, not
    crash and not trigger a scan."""
    payload = {
        "object_kind": "merge_request",
        "user": {"username": "mchen"},
        "project": {"id": 15, "git_http_url": REPO_URL},
        "object_attributes": {
            "iid": 42,
            "action": "approved",
            "state": "opened",
        },
    }
    client = _build_client(captured, _manifest_single_service())
    r = client.post(
        "/api/webhook",
        json=payload,
        headers={"X-Gitlab-Token": SECRET},
    )
    assert r.status_code == 200
    assert r.json()["status"] == "ignored"
    assert len(captured) == 0


def test_create_app_rejects_invalid_programmatic_manifest() -> None:
    """A manifest with overlapping path_in_repo passed directly to create_app
    must be caught at app-build time (same invariant the YAML loader enforces)."""
    from app.services.manifest import ManifestValidationError

    bad = ServiceGroupManifest(
        groups=[ServiceGroup(name="g", services=[
            Service(name="parent", repo_url="http://x/m.git", path_in_repo="services"),
            Service(name="child", repo_url="http://x/m.git", path_in_repo="services/a"),
        ])]
    )
    with pytest.raises(ManifestValidationError):
        create_app(scanner=lambda sc: None, webhook_secret=SECRET, manifest=bad)


def test_webhook_with_no_token_when_secret_disabled(
    captured: list[ServiceChange],
) -> None:
    """webhook_secret=None disables validation entirely."""
    async def capture(sc: ServiceChange) -> None:
        captured.append(sc)

    app = create_app(scanner=capture, webhook_secret=None, manifest=_manifest_single_service())
    with TestClient(app) as client:
        r = client.post(
            "/api/webhook",
            json=_push_payload(after="abc111", files=["src/X.java"]),
        )
        assert r.status_code == 200
