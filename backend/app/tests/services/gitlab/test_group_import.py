"""Tests for GitLabGroupClient (FEAT-030 group import)."""
from __future__ import annotations

import httpx
import pytest

from app.services.gitlab.group_import import (
    GitLabAuthError,
    GitLabGroupClient,
    GroupNotFoundError,
)


class _MockTransport(httpx.AsyncBaseTransport):
    """Routes by (METHOD, path-prefix). Records calls.

    Unlike artifact_discovery's transport, this keys on method too, because
    the GitLab hooks endpoint uses the same path for GET (list) and POST
    (create).
    """

    def __init__(self, routes: dict[tuple[str, str], tuple[int, object]]):
        self.routes = routes
        self.calls: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        path = request.url.path
        method = request.method
        match = None
        for (m, prefix), response in self.routes.items():
            if m == method and path.startswith(prefix):
                if match is None or len(prefix) > len(match[0]):
                    match = (prefix, response)
        if match is None:
            return httpx.Response(404, text="not found", request=request)
        status, payload = match[1]
        if isinstance(payload, (dict, list)):
            return httpx.Response(status, json=payload, request=request)
        return httpx.Response(status, text=str(payload), request=request)


def _client(routes) -> tuple[GitLabGroupClient, _MockTransport]:
    transport = _MockTransport(routes)
    http = httpx.AsyncClient(transport=transport)
    return (
        GitLabGroupClient(
            gitlab_url="http://gitlab.test", access_token="t", client=http,
        ),
        transport,
    )


def _proj(pid: int, path: str, *, branch="main", archived=False, empty=False):
    row = {
        "id": pid,
        "path_with_namespace": path,
        "name": path.rsplit("/", 1)[-1],
        "http_url_to_repo": f"http://gitlab.test/{path}.git",
        "default_branch": None if empty else branch,
        "archived": archived,
        "empty_repo": empty,
    }
    return row


# ── list_group_projects ─────────────────────────────────────────────


async def test_list_maps_http_url_to_repo() -> None:
    routes = {
        ("GET", "/api/v4/groups/"): (200, [_proj(1, "iam/mg/auth")]),
    }
    client, _ = _client(routes)
    repos = await client.list_group_projects("iam/mg")
    assert len(repos) == 1
    r = repos[0]
    assert r.repo_url == "http://gitlab.test/iam/mg/auth.git"  # http_url_to_repo
    assert r.project_id == 1
    assert r.default_branch == "main"
    assert r.empty is False


async def test_list_flags_empty_repo() -> None:
    routes = {("GET", "/api/v4/groups/"): (200, [_proj(2, "iam/mg/new", empty=True)])}
    client, _ = _client(routes)
    repos = await client.list_group_projects("iam/mg")
    assert repos[0].empty is True
    assert repos[0].default_branch is None


async def test_list_bad_group_raises_not_found() -> None:
    routes = {("GET", "/api/v4/groups/"): (404, {"message": "404 Group Not Found"})}
    client, _ = _client(routes)
    with pytest.raises(GroupNotFoundError):
        await client.list_group_projects("nope/nope")


async def test_list_no_token_raises_auth() -> None:
    client = GitLabGroupClient(gitlab_url="http://gitlab.test", access_token=None)
    with pytest.raises(GitLabAuthError):
        await client.list_group_projects("iam/mg")


async def test_list_empty_group_returns_empty() -> None:
    routes = {("GET", "/api/v4/groups/"): (200, [])}
    client, _ = _client(routes)
    assert await client.list_group_projects("iam/mg") == []


# ── fetch_primary_language ──────────────────────────────────────────


async def test_language_picks_dominant() -> None:
    routes = {
        ("GET", "/api/v4/projects/5/languages"): (
            200, {"Java": 74.1, "Shell": 25.9},
        ),
    }
    client, _ = _client(routes)
    assert await client.fetch_primary_language(5) == "Java"


async def test_language_empty_returns_none() -> None:
    routes = {("GET", "/api/v4/projects/5/languages"): (200, {})}
    client, _ = _client(routes)
    assert await client.fetch_primary_language(5) is None


async def test_language_error_returns_none() -> None:
    routes = {("GET", "/api/v4/projects/5/languages"): (500, "boom")}
    client, _ = _client(routes)
    assert await client.fetch_primary_language(5) is None


# ── ensure_push_mr_webhook ──────────────────────────────────────────


async def test_webhook_created_when_absent() -> None:
    routes = {
        ("GET", "/api/v4/projects/9/hooks"): (200, []),
        ("POST", "/api/v4/projects/9/hooks"): (201, {"id": 100}),
    }
    client, transport = _client(routes)
    res = await client.ensure_push_mr_webhook(
        9, hook_url="http://scanner/api/webhook", secret_token="s",
    )
    assert res.outcome == "created"
    assert any(c.method == "POST" for c in transport.calls)


async def test_webhook_idempotent_when_present() -> None:
    routes = {
        ("GET", "/api/v4/projects/9/hooks"): (
            200, [{"id": 1, "url": "http://scanner/api/webhook"}],
        ),
        ("POST", "/api/v4/projects/9/hooks"): (201, {"id": 100}),
    }
    client, transport = _client(routes)
    res = await client.ensure_push_mr_webhook(
        9, hook_url="http://scanner/api/webhook", secret_token="s",
    )
    assert res.outcome == "exists"
    assert not any(c.method == "POST" for c in transport.calls)  # no create


async def test_webhook_failure_reported_not_raised() -> None:
    routes = {
        ("GET", "/api/v4/projects/9/hooks"): (200, []),
        ("POST", "/api/v4/projects/9/hooks"): (403, {"message": "insufficient scope"}),
    }
    client, _ = _client(routes)
    res = await client.ensure_push_mr_webhook(
        9, hook_url="http://scanner/api/webhook", secret_token="s",
    )
    assert res.outcome == "failed"
    assert res.detail
