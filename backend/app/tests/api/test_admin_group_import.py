"""Tests for group import endpoints (FEAT-030):
discover-group / import-group / sync-group.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

import httpx
import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import settings
from app.db import Base, ProjectRow, make_sqlite_engine
from app.db.models import ServiceRecordRow
from app.main import create_app

TOKEN = "test-admin-token-gi"
HEADERS = {"X-Admin-Token": TOKEN}


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(settings, "SCANNER_ADMIN_TOKEN", TOKEN)
    monkeypatch.setattr(settings, "MANIFEST_PATH", None)
    monkeypatch.setattr(settings, "GITLAB_URL", "http://gitlab.test")
    monkeypatch.setattr(settings, "GITLAB_ACCESS_TOKEN", "t")
    monkeypatch.setattr(settings, "SCANNER_PUBLIC_URL", "http://scanner.test")
    monkeypatch.setattr(settings, "WEBHOOK_SECRET", "whsecret")
    monkeypatch.setattr(settings, "API_PREFIX", "/api")


class _MockTransport(httpx.AsyncBaseTransport):
    """Routes by (METHOD, path-prefix); hooks GET/POST share a path."""

    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], tuple[int, object]] = {}
        self.calls: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        path, method = request.url.path, request.method
        match = None
        for (m, prefix), resp in self.routes.items():
            if m == method and path.startswith(prefix):
                if match is None or len(prefix) > len(match[0]):
                    match = (prefix, resp)
        if match is None:
            return httpx.Response(404, text="no route", request=request)
        status_code, payload = match[1]
        if isinstance(payload, (dict, list)):
            return httpx.Response(status_code, json=payload, request=request)
        return httpx.Response(status_code, text=str(payload), request=request)


@dataclass
class _Env:
    app: object
    http: httpx.AsyncClient
    factory: async_sessionmaker
    transport: _MockTransport


@pytest.fixture
async def env():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    app = create_app(scanner=lambda sc: None, webhook_secret=None)
    app.state.session_factory = factory
    transport = _MockTransport()
    app.state.gitlab_http_client = httpx.AsyncClient(transport=transport)
    http = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test",
    )
    yield _Env(app=app, http=http, factory=factory, transport=transport)
    await http.aclose()
    await app.state.gitlab_http_client.aclose()
    await engine.dispose()


def _proj(pid, path, *, branch="main", archived=False, empty=False):
    return {
        "id": pid,
        "path_with_namespace": path,
        "name": path.rsplit("/", 1)[-1],
        "http_url_to_repo": f"http://gitlab.test/{path}.git",
        "default_branch": None if empty else branch,
        "archived": archived,
        "empty_repo": empty,
    }


async def _seed_service(factory, *, project, name, repo_url):
    async with factory() as s:
        s.add(ProjectRow(key=project, name=project, enabled=True,
                         created_at=datetime.now()))
        now = datetime.now()
        s.add(ServiceRecordRow(
            project=project, group_name=project, name=name, repo_url=repo_url,
            ref="main", path_in_repo=".", language="java", framework=None,
            service_type="service", internal_url=None, enabled=True,
            created_at=now, updated_at=now,
        ))
        await s.commit()


# ── discover ────────────────────────────────────────────────────────


async def test_auth_required(env):
    r = await env.http.post(
        "/api/admin/projects/discover-group", json={"group_path": "iam/mg"},
    )
    assert r.status_code == 401


async def test_discover_happy(env):
    env.transport.routes = {
        ("GET", "/api/v4/groups/"): (200, [
            _proj(1, "iam/mg/auth"),
            _proj(2, "iam/mg/new-svc", empty=True),
        ]),
        ("GET", "/api/v4/projects/1/languages"): (200, {"Java": 90.0, "Shell": 10.0}),
        ("GET", "/api/v4/projects/2/languages"): (200, {}),
    }
    r = await env.http.post(
        "/api/admin/projects/discover-group",
        json={"group_path": "iam/mg", "project_key": "iam-mg"}, headers=HEADERS,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 2
    by_path = {i["path"]: i for i in body["items"]}
    auth = by_path["iam/mg/auth"]
    assert auth["repo_url"] == "http://gitlab.test/iam/mg/auth.git"  # http_url_to_repo
    assert auth["suggested_name"] == "auth"
    assert auth["suggested_language"] == "Java"
    assert auth["status"] == "new" and auth["selectable"] is True
    assert by_path["iam/mg/new-svc"]["status"] == "empty"


async def test_discover_conflict_status(env):
    await _seed_service(
        env.factory, project="other", name="x",
        repo_url="http://gitlab.test/iam/mg/auth.git",
    )
    env.transport.routes = {
        ("GET", "/api/v4/groups/"): (200, [_proj(1, "iam/mg/auth")]),
        ("GET", "/api/v4/projects/1/languages"): (200, {"Java": 100.0}),
    }
    r = await env.http.post(
        "/api/admin/projects/discover-group",
        json={"group_path": "iam/mg", "project_key": "iam-mg"}, headers=HEADERS,
    )
    item = r.json()["items"][0]
    assert item["status"] == "conflict-other-project"
    assert item["conflict_project"] == "other"
    assert item["selectable"] is False


async def test_discover_bad_group_404(env):
    env.transport.routes = {
        ("GET", "/api/v4/groups/"): (404, {"message": "404 Group Not Found"}),
    }
    r = await env.http.post(
        "/api/admin/projects/discover-group",
        json={"group_path": "nope/nope"}, headers=HEADERS,
    )
    assert r.status_code == 404


# ── import ──────────────────────────────────────────────────────────


def _import_body(project_key="iam-mg", repos=None):
    return {
        "project_key": project_key, "project_name": "IAM MG",
        "group_path": "iam/mg",
        "repos": repos or [{
            "project_id": 1,
            "repo_url": "http://gitlab.test/iam/mg/auth.git",
            "name": "auth", "group_name": "iam-mg", "ref": "main",
            "language": "java",
        }],
    }


async def test_import_creates_service_manifest_and_webhook(env):
    env.transport.routes = {
        ("GET", "/api/v4/projects/1/hooks"): (200, []),
        ("POST", "/api/v4/projects/1/hooks"): (201, {"id": 10}),
    }
    r = await env.http.post(
        "/api/admin/projects/import-group", json=_import_body(), headers=HEADERS,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["created"] == 1
    assert body["items"][0]["outcome"] == "created"
    assert body["items"][0]["webhook"] == "created"
    manifest = env.app.state.manifest
    assert manifest.services_for_repo(
        "http://gitlab.test/iam/mg/auth.git"
    )[0].project == "iam-mg"
    assert any(c.method == "POST" and c.url.path.endswith("/hooks")
               for c in env.transport.calls)


async def test_import_webhook_skipped_without_public_url(env, monkeypatch):
    monkeypatch.setattr(settings, "SCANNER_PUBLIC_URL", None)
    r = await env.http.post(
        "/api/admin/projects/import-group", json=_import_body(), headers=HEADERS,
    )
    item = r.json()["items"][0]
    assert item["outcome"] == "created"          # service still registered
    assert item["webhook"] == "skipped"
    assert not any(c.url.path.endswith("/hooks") for c in env.transport.calls)


async def test_import_webhook_failure_does_not_abort(env):
    env.transport.routes = {
        ("GET", "/api/v4/projects/1/hooks"): (200, []),
        ("POST", "/api/v4/projects/1/hooks"): (403, {"message": "insufficient_scope"}),
    }
    r = await env.http.post(
        "/api/admin/projects/import-group", json=_import_body(), headers=HEADERS,
    )
    item = r.json()["items"][0]
    assert item["outcome"] == "created"          # row committed
    assert item["webhook"] == "failed"


async def test_import_conflict_skipped_batch_continues(env):
    await _seed_service(
        env.factory, project="other", name="x",
        repo_url="http://gitlab.test/iam/mg/auth.git",
    )
    env.transport.routes = {
        ("GET", "/api/v4/projects/2/hooks"): (200, []),
        ("POST", "/api/v4/projects/2/hooks"): (201, {"id": 11}),
    }
    repos = [
        {"project_id": 1, "repo_url": "http://gitlab.test/iam/mg/auth.git",
         "name": "auth"},                                    # conflict
        {"project_id": 2, "repo_url": "http://gitlab.test/iam/mg/idm.git",
         "name": "idm"},                                     # new
    ]
    r = await env.http.post(
        "/api/admin/projects/import-group",
        json=_import_body(repos=repos), headers=HEADERS,
    )
    body = r.json()
    outcomes = {i["repo_url"]: i["outcome"] for i in body["items"]}
    assert outcomes["http://gitlab.test/iam/mg/auth.git"] == "skipped-conflict"
    assert outcomes["http://gitlab.test/iam/mg/idm.git"] == "created"
    assert body["created"] == 1 and body["skipped"] == 1


# ── sync ────────────────────────────────────────────────────────────


async def test_sync_adds_only_new(env):
    await _seed_service(
        env.factory, project="iam-mg", name="auth",
        repo_url="http://gitlab.test/iam/mg/auth.git",
    )
    env.transport.routes = {
        ("GET", "/api/v4/groups/"): (200, [
            _proj(1, "iam/mg/auth"),        # already registered
            _proj(2, "iam/mg/idm"),         # new
        ]),
        ("GET", "/api/v4/projects/2/languages"): (200, {"Java": 100.0}),
        ("GET", "/api/v4/projects/1/hooks"): (200, [
            {"id": 1, "url": "http://scanner.test/api/webhook"},
        ]),
        ("GET", "/api/v4/projects/2/hooks"): (200, []),
        ("POST", "/api/v4/projects/2/hooks"): (201, {"id": 20}),
    }
    r = await env.http.post(
        "/api/admin/projects/iam-mg/sync-group",
        json={"group_path": "iam/mg"}, headers=HEADERS,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["added"] == 1
    statuses = {i["repo_url"]: i["status"] for i in body["items"]}
    assert statuses["http://gitlab.test/iam/mg/auth.git"] == "already-registered"
    assert statuses["http://gitlab.test/iam/mg/idm.git"] == "new"


async def test_sync_missing_project_404(env):
    r = await env.http.post(
        "/api/admin/projects/ghost/sync-group",
        json={"group_path": "iam/mg"}, headers=HEADERS,
    )
    assert r.status_code == 404
