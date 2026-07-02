"""GitLab artifact discovery — find the producing repo for a Maven
SNAPSHOT artifact (task #166 layer 2).

Given a missing dependency like `com.paraview.aam:tap-client:1.0.0-SNAPSHOT`,
ask GitLab "which project in our group has a pom.xml declaring this
artifact?" so the operator (and future scan orchestrator) knows what
to scan first.

Two strategies, tried in order:
  1. **Search API** (`GET /search?scope=blobs`): one round trip; finds
     the artifact name in any pom.xml across the whole instance.
     Requires GitLab's Elasticsearch / advanced search backend
     (available on EE / paid; not always on free tier).
  2. **Project enumeration**: list projects in the configured group,
     fetch each one's root `pom.xml` via Files API, parse it. Slower
     (N requests for N projects) but works on every GitLab instance.

Result is cached per (group_id, artifact_id) for the lifetime of the
discovery instance, so repeated lookups during a single scan don't
re-hit the API.

This phase does NOT auto-queue the producer for scanning — it just
discovers it. Auto-queue is the next phase, needs ScanCoordinator
integration.
"""
from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import quote

import httpx

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RepoRef:
    """A GitLab project that produces a Maven artifact."""

    project_path: str              # e.g. "aigs-security/tap-platform"
    project_id: int                # GitLab numeric ID
    default_branch: str            # "main" / "master" / whatever
    discovered_via: str            # "search" | "enumeration" — for debugging

    @property
    def web_url(self) -> str:
        """For human-readable logs only. Doesn't include base URL."""
        return f"/{self.project_path}"


class ArtifactDiscovery:
    """Async, cached lookup of which GitLab project produces a Maven
    artifact.

    Instantiate once per scan run (or once per worker). Reuses an
    httpx.AsyncClient with the operator's GitLab access token.
    """

    def __init__(
        self,
        *,
        gitlab_url: str,
        access_token: str,
        group_namespace: str | None = None,
        http_timeout: float = 15.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        """Args:
          - gitlab_url: base URL (e.g. "https://gitlab.example.com")
          - access_token: PAT with `read_api` + `read_repository` scopes
          - group_namespace: restrict enumeration to this group (e.g.
            "aigs-security"). If None, falls back to instance-wide
            search (slow without Elasticsearch).
          - client: injected httpx client for tests
        """
        self._base = gitlab_url.rstrip("/")
        self._token = access_token
        self._group_namespace = group_namespace
        self._timeout = http_timeout
        self._client = client
        # Cache: (group, artifact_id) → RepoRef | None (None = not found)
        self._cache: dict[tuple[str | None, str], RepoRef | None] = {}

    async def find_producer_repo(
        self,
        *,
        group_id: str,        # Maven groupId, e.g. "com.paraview.aam"
        artifact_id: str,     # Maven artifactId, e.g. "tap-client"
    ) -> RepoRef | None:
        """Resolve the GitLab project whose pom.xml declares this artifact.

        Returns None when nothing is found (operator should still be
        notified — Layer 1's missing-SNAPSHOT warning covers that)."""
        cache_key = (group_id, artifact_id)
        if cache_key in self._cache:
            return self._cache[cache_key]

        client = self._client or httpx.AsyncClient(timeout=self._timeout)
        owns_client = self._client is None
        try:
            # Strategy 1: GitLab Search API (fastest when available).
            ref = await self._search_api(client, group_id, artifact_id)
            if ref is not None:
                self._cache[cache_key] = ref
                return ref

            # Strategy 2: enumerate group projects + fetch poms.
            if self._group_namespace:
                ref = await self._enumerate_projects(
                    client, group_id, artifact_id,
                )
                if ref is not None:
                    self._cache[cache_key] = ref
                    return ref
        finally:
            if owns_client:
                await client.aclose()

        self._cache[cache_key] = None
        return None

    async def _search_api(
        self,
        client: httpx.AsyncClient,
        group_id: str,
        artifact_id: str,
    ) -> RepoRef | None:
        """Use GitLab's Search API. Looks for `<artifactId>X</artifactId>`
        inside pom.xml files. Returns None on any error (Strategy 2 retries)."""
        query = f"<artifactId>{artifact_id}</artifactId>"
        url = f"{self._base}/api/v4/search"
        params = {
            "scope": "blobs",
            "search": query,
        }
        try:
            resp = await client.get(
                url,
                params=params,
                headers=self._headers(),
                follow_redirects=True,
            )
            resp.raise_for_status()
            hits = resp.json()
        except (httpx.HTTPError, ValueError):
            logger.debug(
                "artifact_discovery: search API unavailable for %s:%s",
                group_id, artifact_id,
            )
            return None

        for hit in hits:
            if not hit.get("filename", "").endswith("pom.xml"):
                continue
            data = hit.get("data", "")
            if not _pom_declares_artifact(data, group_id, artifact_id):
                continue
            project_id = hit.get("project_id")
            if project_id is None:
                continue
            project = await self._fetch_project(client, project_id)
            if project is None:
                continue
            return RepoRef(
                project_path=project["path_with_namespace"],
                project_id=project_id,
                default_branch=project.get("default_branch") or "main",
                discovered_via="search",
            )
        return None

    async def _enumerate_projects(
        self,
        client: httpx.AsyncClient,
        group_id: str,
        artifact_id: str,
    ) -> RepoRef | None:
        """Fallback: list projects in the configured group and fetch
        each one's root pom.xml until we find one declaring the artifact."""
        projects = await self._list_group_projects(client)
        for project in projects:
            project_id = project["id"]
            ref = project.get("default_branch") or "main"
            pom = await self._fetch_file(
                client, project_id, "pom.xml", ref,
            )
            if pom is None:
                continue
            if _pom_declares_artifact(pom, group_id, artifact_id):
                return RepoRef(
                    project_path=project["path_with_namespace"],
                    project_id=project_id,
                    default_branch=ref,
                    discovered_via="enumeration",
                )
        return None

    async def _list_group_projects(
        self, client: httpx.AsyncClient,
    ) -> list[dict]:
        """Paginated list of projects under the configured group.
        Returns flat list; caller iterates."""
        if not self._group_namespace:
            return []
        url = (
            f"{self._base}/api/v4/groups/"
            f"{quote(self._group_namespace, safe='')}/projects"
        )
        out: list[dict] = []
        page = 1
        while True:
            try:
                resp = await client.get(
                    url,
                    params={
                        "per_page": "100",
                        "page": str(page),
                        "include_subgroups": "true",
                        "with_shared": "false",
                    },
                    headers=self._headers(),
                )
                resp.raise_for_status()
                rows = resp.json()
            except (httpx.HTTPError, ValueError) as exc:
                logger.warning(
                    "artifact_discovery: failed to list group %s page %d: %s",
                    self._group_namespace, page, exc,
                )
                return out
            if not rows:
                break
            out.extend(rows)
            if len(rows) < 100:
                break
            page += 1
        return out

    async def _fetch_project(
        self, client: httpx.AsyncClient, project_id: int,
    ) -> dict | None:
        url = f"{self._base}/api/v4/projects/{project_id}"
        try:
            resp = await client.get(url, headers=self._headers())
            resp.raise_for_status()
            return resp.json()
        except (httpx.HTTPError, ValueError):
            return None

    async def _fetch_file(
        self,
        client: httpx.AsyncClient,
        project_id: int,
        file_path: str,
        ref: str,
    ) -> str | None:
        """Fetch raw file contents via the Files API. Returns text
        content or None if not found / error."""
        url = (
            f"{self._base}/api/v4/projects/{project_id}/repository/files/"
            f"{quote(file_path, safe='')}/raw"
        )
        try:
            resp = await client.get(
                url,
                params={"ref": ref},
                headers=self._headers(),
            )
            if resp.status_code == 404:
                return None
            resp.raise_for_status()
            return resp.text
        except (httpx.HTTPError, ValueError):
            return None

    def _headers(self) -> dict[str, str]:
        return {"PRIVATE-TOKEN": self._token}


# ── pom.xml content check ────────────────────────────────────────────


def _pom_declares_artifact(
    pom_text: str, group_id: str, artifact_id: str,
) -> bool:
    """True if the pom.xml has `<artifactId>X</artifactId>` AT PROJECT
    LEVEL (not inside <dependency> or <parent>).

    We use a lightweight check rather than full XML parse:
      - Find the FIRST top-level `<artifactId>...</artifactId>` after the
        opening `<project>` tag, BEFORE any `<dependencies>` or `<parent>`.
      - If matches, declare it. Otherwise no.

    This is "good enough" for the common case where the producing pom
    declares its artifact at the project root before listing
    dependencies. Multi-module parent poms have packaging=pom and may
    still match, which is correct (the parent is the project root).
    """
    # Trim everything from <dependencies> onward — we don't want to
    # match an artifactId inside a <dependency>.
    cut = pom_text.find("<dependencies")
    head = pom_text if cut < 0 else pom_text[:cut]

    # Inside <parent>...</parent>, ignore the artifactId (that's the
    # parent project's id, not ours).
    head_no_parent = re.sub(
        r"<parent>.*?</parent>",
        "",
        head,
        flags=re.DOTALL,
    )

    # Find groupId + artifactId at project-root level. Mukul975-style
    # tolerant: don't require XML namespace prefix.
    a_match = re.search(
        r"<artifactId>\s*([^<\s]+)\s*</artifactId>", head_no_parent,
    )
    if a_match is None:
        return False
    found_artifact = a_match.group(1).strip()
    if found_artifact != artifact_id:
        return False

    # groupId may be inherited from parent — only check if present
    g_match = re.search(
        r"<groupId>\s*([^<\s]+)\s*</groupId>", head_no_parent,
    )
    if g_match is None:
        # Group inherited from parent; trust the artifactId match.
        return True
    found_group = g_match.group(1).strip()
    return found_group == group_id
