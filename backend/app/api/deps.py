"""Shared FastAPI dependencies (settings, coordinator, manifest, scanner).

Following fastapi/full-stack-fastapi-template — dependencies are tiny
accessors over `request.app.state` so routes stay testable.
"""
from typing import Annotated

import hmac
from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncSession

from app.core.config import settings
from app.services.coordinator import ScanCoordinator
from app.services.gitlab.group_import import GitLabGroupClient
from app.services.manifest import ServiceGroupManifest


def get_coordinator(request: Request) -> ScanCoordinator:
    return request.app.state.coordinator


def get_manifest(request: Request) -> ServiceGroupManifest:
    return request.app.state.manifest


def get_webhook_secret(request: Request) -> str | None:
    return request.app.state.webhook_secret


def get_session_factory(request: Request) -> async_sessionmaker[AsyncSession]:
    return request.app.state.session_factory


def get_gitlab_group_client(request: Request) -> GitLabGroupClient:
    """GitLab client for group import (FEAT-030).

    Reads GITLAB_URL / GITLAB_ACCESS_TOKEN live off the settings singleton
    (config_store hot-patches them), mirroring source.resolve_project. Tests
    inject a mock-transport client via app.state.gitlab_http_client.
    """
    return GitLabGroupClient(
        gitlab_url=settings.GITLAB_URL,
        access_token=settings.GITLAB_ACCESS_TOKEN,
        client=getattr(request.app.state, "gitlab_http_client", None),
    )


def require_admin_token(
    x_admin_token: Annotated[str | None, Header(alias="X-Admin-Token")] = None,
) -> None:
    """Gate all /api/v1/admin/* endpoints behind a shared secret.

    omniapi (management console) holds the token; scanner verifies it
    with timing-safe compare. If scanner has no token configured at all,
    admin endpoints are disabled (503) — fail-closed.
    """
    expected = settings.SCANNER_ADMIN_TOKEN
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin API not configured (SCANNER_ADMIN_TOKEN unset)",
        )
    if not x_admin_token or not hmac.compare_digest(x_admin_token, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Admin-Token",
        )


CoordinatorDep = Annotated[ScanCoordinator, Depends(get_coordinator)]
ManifestDep = Annotated[ServiceGroupManifest, Depends(get_manifest)]
WebhookSecretDep = Annotated[str | None, Depends(get_webhook_secret)]
SessionFactoryDep = Annotated[
    async_sessionmaker[AsyncSession], Depends(get_session_factory),
]
GroupClientDep = Annotated[GitLabGroupClient, Depends(get_gitlab_group_client)]
AdminAuth = Annotated[None, Depends(require_admin_token)]
