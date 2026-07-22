"""GitLab group import (FEAT-030).

Discover every repository under a GitLab group path, so the console can
register a whole project in one shot instead of the operator adding each
service by hand. Three capabilities:

  1. ``list_group_projects`` — paginated enumeration of a group (incl.
     subgroups). This is the "identify all repos" step.
  2. ``fetch_primary_language`` — GitLab ``/languages`` to suggest a
     service's ``language`` field.
  3. ``ensure_push_mr_webhook`` — idempotently register a push/MR webhook
     on a repo pointing back at this scanner, so pushes actually trigger
     scans without a manual GitLab config step.

Reuses the client idioms from ``artifact_discovery`` (injectable
``httpx.AsyncClient`` for tests, ``PRIVATE-TOKEN`` header, best-effort
``except (httpx.HTTPError, ValueError)``, ``len(rows) < 100`` pagination
terminator) but is a separate, purpose-built class — group import needs an
arbitrary group path per call, no caching, and three new API calls.

IMPORTANT (webhook routing invariant): a discovered repo's ``repo_url`` is
GitLab's ``http_url_to_repo`` (the ``.git`` HTTP clone URL). Inbound
webhooks are routed to a service by matching ``project.git_http_url``
(parser.py), so the value stored on the service row MUST be this field —
not ``web_url`` / ``path_with_namespace`` — or events map to no service.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Literal
from urllib.parse import quote

import httpx

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DiscoveredRepo:
    """One GitLab project found under a group."""

    project_id: int
    path_with_namespace: str      # "iam/middleground/auth"
    name: str                     # GitLab project display name
    repo_url: str                 # http_url_to_repo — load-bearing (see module doc)
    default_branch: str | None    # None for an empty repo
    archived: bool
    empty: bool                   # empty_repo == True OR no default_branch


WebhookOutcome = Literal["created", "exists", "failed", "skipped"]


@dataclass(frozen=True)
class WebhookResult:
    outcome: WebhookOutcome
    detail: str | None = None


class GroupNotFoundError(Exception):
    """The group path returned 404/403 on its first page of projects."""


class GitLabAuthError(Exception):
    """No access token configured, or GitLab returned 401."""


class GitLabGroupClient:
    """Async, per-call GitLab group enumeration + webhook registration.

    Pass an ``httpx.AsyncClient`` to inject a mock transport in tests;
    otherwise a client is built and closed per top-level call.
    """

    def __init__(
        self,
        *,
        gitlab_url: str,
        access_token: str | None,
        http_timeout: float = 15.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base = (gitlab_url or "").rstrip("/")
        self._token = access_token
        self._timeout = http_timeout
        self._client = client

    # ── public API ───────────────────────────────────────────────────

    async def list_group_projects(self, group_path: str) -> list[DiscoveredRepo]:
        """Enumerate all projects under ``group_path`` (incl. subgroups).

        Raises:
            GitLabAuthError: no token, or the first page returned 401.
            GroupNotFoundError: the first page returned 404/403 (bad path
                / no access). Errors on *later* pages are best-effort — the
                repos gathered so far are returned.
        """
        if not self._token:
            raise GitLabAuthError("GITLAB_ACCESS_TOKEN not configured")

        client, owns = self._acquire()
        try:
            return await self._list_group_projects(client, group_path)
        finally:
            if owns:
                await client.aclose()

    async def fetch_primary_language(self, project_id: int) -> str | None:
        """Return the dominant language of a repo, or None on empty/error."""
        client, owns = self._acquire()
        try:
            return await self._fetch_primary_language(client, project_id)
        finally:
            if owns:
                await client.aclose()

    async def ensure_push_mr_webhook(
        self, project_id: int, *, hook_url: str, secret_token: str | None,
    ) -> WebhookResult:
        """Idempotently create a push+MR webhook on ``project_id``.

        Never raises: any failure is reported as ``WebhookResult("failed")``
        so a webhook problem cannot abort a batch import.
        """
        client, owns = self._acquire()
        try:
            return await self._ensure_webhook(
                client, project_id, hook_url, secret_token,
            )
        finally:
            if owns:
                await client.aclose()

    # ── internals ────────────────────────────────────────────────────

    def _acquire(self) -> tuple[httpx.AsyncClient, bool]:
        if self._client is not None:
            return self._client, False
        return httpx.AsyncClient(timeout=self._timeout), True

    def _headers(self) -> dict[str, str]:
        return {"PRIVATE-TOKEN": self._token or ""}

    async def _list_group_projects(
        self, client: httpx.AsyncClient, group_path: str,
    ) -> list[DiscoveredRepo]:
        url = f"{self._base}/api/v4/groups/{quote(group_path, safe='')}/projects"
        out: list[DiscoveredRepo] = []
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
            except httpx.HTTPError as exc:
                if page == 1:
                    raise GroupNotFoundError(
                        f"failed to reach GitLab for group {group_path!r}: {exc}"
                    ) from exc
                logger.warning(
                    "group_import: list %s page %d failed: %s",
                    group_path, page, exc,
                )
                return out

            if page == 1 and resp.status_code in (401,):
                raise GitLabAuthError(f"GitLab 401 listing group {group_path!r}")
            if page == 1 and resp.status_code in (403, 404):
                raise GroupNotFoundError(
                    f"group {group_path!r} not found or inaccessible "
                    f"(HTTP {resp.status_code})"
                )

            try:
                resp.raise_for_status()
                rows = resp.json()
            except (httpx.HTTPError, ValueError) as exc:
                logger.warning(
                    "group_import: list %s page %d failed: %s",
                    group_path, page, exc,
                )
                return out

            if not rows:
                break
            for row in rows:
                out.append(_row_to_repo(row))
            if len(rows) < 100:
                break
            page += 1
        return out

    async def _fetch_primary_language(
        self, client: httpx.AsyncClient, project_id: int,
    ) -> str | None:
        url = f"{self._base}/api/v4/projects/{project_id}/languages"
        try:
            resp = await client.get(url, headers=self._headers())
            resp.raise_for_status()
            langs = resp.json()
        except (httpx.HTTPError, ValueError):
            return None
        if not isinstance(langs, dict) or not langs:
            return None
        return max(langs, key=langs.get)

    async def _ensure_webhook(
        self,
        client: httpx.AsyncClient,
        project_id: int,
        hook_url: str,
        secret_token: str | None,
    ) -> WebhookResult:
        hooks_url = f"{self._base}/api/v4/projects/{project_id}/hooks"
        # 1. Idempotency: skip if a hook already points at our URL.
        try:
            resp = await client.get(hooks_url, headers=self._headers())
            resp.raise_for_status()
            existing = resp.json()
            if isinstance(existing, list) and any(
                h.get("url") == hook_url for h in existing
            ):
                return WebhookResult("exists")
        except (httpx.HTTPError, ValueError) as exc:
            # Couldn't list — fall through and try to create; if that also
            # fails we report "failed".
            logger.warning(
                "group_import: list hooks for project %d failed: %s",
                project_id, exc,
            )

        # 2. Create.
        try:
            resp = await client.post(
                hooks_url,
                headers=self._headers(),
                json={
                    "url": hook_url,
                    "push_events": True,
                    "merge_requests_events": True,
                    "token": secret_token or "",
                    "enable_ssl_verification": True,
                },
            )
            resp.raise_for_status()
            return WebhookResult("created")
        except (httpx.HTTPError, ValueError) as exc:
            return WebhookResult("failed", detail=str(exc))


def _row_to_repo(row: dict) -> DiscoveredRepo:
    default_branch = row.get("default_branch")
    return DiscoveredRepo(
        project_id=row["id"],
        path_with_namespace=row.get("path_with_namespace", ""),
        name=row.get("name", ""),
        repo_url=row["http_url_to_repo"],
        default_branch=default_branch,
        archived=bool(row.get("archived", False)),
        empty=bool(row.get("empty_repo", False)) or default_branch is None,
    )
