"""Tests for ArtifactDiscovery (task #166 layer 2 phase 1 — discovery only,
no auto-queue yet)."""
from __future__ import annotations

import json

import httpx
import pytest

from app.services.gitlab.artifact_discovery import (
    ArtifactDiscovery,
    RepoRef,
    _pom_declares_artifact,
)


# ── pom.xml content check ──────────────────────────────────────────


def test_pom_declares_artifact_simple() -> None:
    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
        <groupId>com.paraview.aam</groupId>
        <artifactId>tap-client</artifactId>
        <version>1.0.0-SNAPSHOT</version>
    </project>"""
    assert _pom_declares_artifact(pom, "com.paraview.aam", "tap-client")


def test_pom_declares_artifact_ignores_dependency_decl() -> None:
    """If artifactId appears inside <dependencies>, it's a CONSUMING
    pom, not the producer — must not match."""
    pom = """<project>
        <groupId>com.paraview.aam</groupId>
        <artifactId>tenant-manager</artifactId>
        <version>1.0.0-SNAPSHOT</version>
        <dependencies>
            <dependency>
                <groupId>com.paraview.aam</groupId>
                <artifactId>tap-client</artifactId>
                <version>1.0.0-SNAPSHOT</version>
            </dependency>
        </dependencies>
    </project>"""
    # `tenant-manager` IS the producer (declared above <dependencies>)
    assert _pom_declares_artifact(pom, "com.paraview.aam", "tenant-manager")
    # `tap-client` is NOT — it only appears as a dependency
    assert not _pom_declares_artifact(pom, "com.paraview.aam", "tap-client")


def test_pom_ignores_artifact_inside_parent() -> None:
    """<parent>'s artifactId is the parent project's id, not ours."""
    pom = """<project>
        <parent>
            <groupId>com.paraview.aam</groupId>
            <artifactId>aam-parent</artifactId>
            <version>1.0.0-SNAPSHOT</version>
        </parent>
        <artifactId>common-auth</artifactId>
    </project>"""
    # Only `common-auth` matches; `aam-parent` (inside <parent>) doesn't
    assert _pom_declares_artifact(pom, "com.paraview.aam", "common-auth")
    assert not _pom_declares_artifact(pom, "com.paraview.aam", "aam-parent")


def test_pom_inherits_group_from_parent() -> None:
    """When groupId is missing at project level, accept on artifactId match."""
    pom = """<project>
        <parent>
            <groupId>com.paraview.aam</groupId>
            <artifactId>aam-parent</artifactId>
            <version>1.0.0-SNAPSHOT</version>
        </parent>
        <artifactId>common-auth</artifactId>
    </project>"""
    assert _pom_declares_artifact(pom, "anything-or-blank", "common-auth")


def test_pom_no_match_when_wrong_group() -> None:
    pom = """<project>
        <groupId>com.other.org</groupId>
        <artifactId>tap-client</artifactId>
    </project>"""
    assert not _pom_declares_artifact(pom, "com.paraview.aam", "tap-client")


# ── HTTP integration via httpx mock transport ──────────────────────


class _MockTransport(httpx.AsyncBaseTransport):
    """Records calls + returns hand-coded responses based on URL path."""

    def __init__(self, routes: dict[str, tuple[int, str | dict]]):
        self.routes = routes
        self.calls: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        path = request.url.path
        # Match longest-prefix route
        match = None
        for prefix, response in self.routes.items():
            if path.startswith(prefix):
                if match is None or len(prefix) > len(match[0]):
                    match = (prefix, response)
        if match is None:
            return httpx.Response(404, text="not found", request=request)
        status, payload = match[1]
        if isinstance(payload, dict) or isinstance(payload, list):
            return httpx.Response(status, json=payload, request=request)
        return httpx.Response(status, text=str(payload), request=request)


def _make_client(routes) -> tuple[httpx.AsyncClient, _MockTransport]:
    transport = _MockTransport(routes)
    return httpx.AsyncClient(transport=transport), transport


# ── Search API strategy ─────────────────────────────────────────────


async def test_search_api_finds_producer() -> None:
    """When GitLab Search API returns a hit pointing at a project,
    discovery resolves it to a RepoRef."""
    routes = {
        "/api/v4/search": (200, [
            {
                "filename": "pom.xml",
                "data": (
                    "<project>"
                    "<groupId>com.paraview.aam</groupId>"
                    "<artifactId>tap-client</artifactId>"
                    "</project>"
                ),
                "project_id": 42,
            },
        ]),
        "/api/v4/projects/42": (200, {
            "id": 42,
            "path_with_namespace": "aigs-security/tap-platform",
            "default_branch": "main",
        }),
    }
    client, transport = _make_client(routes)
    discovery = ArtifactDiscovery(
        gitlab_url="https://gitlab.test",
        access_token="t",
        client=client,
    )

    result = await discovery.find_producer_repo(
        group_id="com.paraview.aam", artifact_id="tap-client",
    )
    assert result is not None
    assert result.project_path == "aigs-security/tap-platform"
    assert result.project_id == 42
    assert result.default_branch == "main"
    assert result.discovered_via == "search"


async def test_search_api_ignores_consuming_pom() -> None:
    """Search hit on a pom that only USES the artifact (in <dependencies>)
    should be skipped, not returned."""
    routes = {
        "/api/v4/search": (200, [
            {
                "filename": "pom.xml",
                "data": (
                    "<project>"
                    "<groupId>com.paraview.aam</groupId>"
                    "<artifactId>tenant-manager</artifactId>"
                    "<dependencies>"
                    "<dependency>"
                    "<groupId>com.paraview.aam</groupId>"
                    "<artifactId>tap-client</artifactId>"
                    "</dependency>"
                    "</dependencies>"
                    "</project>"
                ),
                "project_id": 99,
            },
        ]),
    }
    client, _ = _make_client(routes)
    discovery = ArtifactDiscovery(
        gitlab_url="https://gitlab.test", access_token="t", client=client,
    )

    result = await discovery.find_producer_repo(
        group_id="com.paraview.aam", artifact_id="tap-client",
    )
    assert result is None


# ── Enumeration fallback ────────────────────────────────────────────


async def test_enumeration_finds_producer_when_search_unavailable() -> None:
    """When Search API returns 403/empty, enumerate group projects."""
    routes = {
        "/api/v4/search": (403, "forbidden"),
        "/api/v4/groups/aigs-security/projects": (200, [
            {
                "id": 10, "path_with_namespace": "aigs-security/aam-parent",
                "default_branch": "main",
            },
            {
                "id": 20, "path_with_namespace": "aigs-security/tap-platform",
                "default_branch": "develop",
            },
        ]),
        "/api/v4/projects/10/repository/files/pom.xml/raw": (200,
            "<project>"
            "<groupId>com.paraview.aam</groupId>"
            "<artifactId>aam-parent</artifactId>"
            "</project>"
        ),
        "/api/v4/projects/20/repository/files/pom.xml/raw": (200,
            "<project>"
            "<groupId>com.paraview.aam</groupId>"
            "<artifactId>tap-client</artifactId>"
            "</project>"
        ),
    }
    client, _ = _make_client(routes)
    discovery = ArtifactDiscovery(
        gitlab_url="https://gitlab.test",
        access_token="t",
        group_namespace="aigs-security",
        client=client,
    )

    result = await discovery.find_producer_repo(
        group_id="com.paraview.aam", artifact_id="tap-client",
    )
    assert result is not None
    assert result.project_path == "aigs-security/tap-platform"
    assert result.project_id == 20
    assert result.default_branch == "develop"
    assert result.discovered_via == "enumeration"


async def test_enumeration_returns_none_when_no_match() -> None:
    """All projects checked, none declares the artifact → None."""
    routes = {
        "/api/v4/search": (200, []),
        "/api/v4/groups/aigs-security/projects": (200, [
            {"id": 10, "path_with_namespace": "aigs-security/aam-parent",
             "default_branch": "main"},
        ]),
        "/api/v4/projects/10/repository/files/pom.xml/raw": (200,
            "<project><artifactId>aam-parent</artifactId></project>"
        ),
    }
    client, _ = _make_client(routes)
    discovery = ArtifactDiscovery(
        gitlab_url="https://gitlab.test",
        access_token="t",
        group_namespace="aigs-security",
        client=client,
    )
    result = await discovery.find_producer_repo(
        group_id="com.paraview.aam", artifact_id="nowhere-to-be-found",
    )
    assert result is None


# ── Caching ─────────────────────────────────────────────────────────


async def test_result_cached_within_instance() -> None:
    """Second lookup for the same artifact uses the cache (no extra HTTP)."""
    routes = {
        "/api/v4/search": (200, [
            {
                "filename": "pom.xml",
                "data": "<project><groupId>com.x</groupId>"
                        "<artifactId>foo</artifactId></project>",
                "project_id": 7,
            },
        ]),
        "/api/v4/projects/7": (200, {
            "id": 7, "path_with_namespace": "x/foo",
            "default_branch": "main",
        }),
    }
    client, transport = _make_client(routes)
    discovery = ArtifactDiscovery(
        gitlab_url="https://gitlab.test", access_token="t", client=client,
    )

    await discovery.find_producer_repo(group_id="com.x", artifact_id="foo")
    call_count_first = len(transport.calls)
    await discovery.find_producer_repo(group_id="com.x", artifact_id="foo")
    call_count_second = len(transport.calls)

    assert call_count_second == call_count_first, "Cache hit should make 0 new HTTP calls"


async def test_negative_result_also_cached() -> None:
    """find_producer_repo() returning None still caches — don't re-query."""
    routes = {
        "/api/v4/search": (200, []),
    }
    client, transport = _make_client(routes)
    discovery = ArtifactDiscovery(
        gitlab_url="https://gitlab.test", access_token="t", client=client,
    )

    await discovery.find_producer_repo(group_id="com.x", artifact_id="nope")
    n_first = len(transport.calls)
    await discovery.find_producer_repo(group_id="com.x", artifact_id="nope")
    n_second = len(transport.calls)
    assert n_second == n_first
