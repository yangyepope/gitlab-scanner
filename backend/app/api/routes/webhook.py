"""GitLab webhook receiver.

Flow per incoming request:
    1. Validate X-Gitlab-Token header against WEBHOOK_SECRET (if configured)
    2. Parse JSON body into ChangeEvent via parser
    3. Map ChangeEvent → list[ServiceChange] using the service group manifest
    4. Submit each ServiceChange to the coordinator (background tasks)
    5. Return 200 OK fast — GitLab default timeout is 10s

Unsupported event types and malformed payloads are answered with 2xx so GitLab
won't retry. We log them and move on.
"""
import asyncio
import hmac
import logging

from fastapi import APIRouter, Header, HTTPException, Request, status

from app.api.deps import CoordinatorDep, ManifestDep, WebhookSecretDep
from app.services.mapper import ChangeEventNotEnrichedError, map_to_services
from app.services.parser import (
    MalformedPayloadError,
    UnsupportedEventError,
    parse_gitlab_webhook,
)

logger = logging.getLogger(__name__)

router = APIRouter()


@router.post("/webhook")
async def webhook(
    request: Request,
    coordinator: CoordinatorDep,
    manifest: ManifestDep,
    webhook_secret: WebhookSecretDep,
    x_gitlab_token: str | None = Header(default=None),
) -> dict[str, object]:
    # 1. Token validation — constant-time to avoid timing side-channels
    if webhook_secret:
        if x_gitlab_token is None or not hmac.compare_digest(
            x_gitlab_token, webhook_secret
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="invalid X-Gitlab-Token",
            )

    # 2. Parse body — generic error to avoid leaking parser internals
    try:
        payload = await request.json()
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="invalid JSON body",
        )

    # 3. Parse to ChangeEvent
    try:
        event = parse_gitlab_webhook(payload)
    except UnsupportedEventError as exc:
        logger.info("webhook ignored: %s", exc)
        return {"status": "ignored", "reason": str(exc)}
    except MalformedPayloadError as exc:
        logger.warning("malformed payload: %s", exc)
        return {"status": "ignored", "reason": str(exc)}

    # 4. Map to ServiceChange list
    try:
        service_changes = map_to_services(event, manifest)
    except ChangeEventNotEnrichedError as exc:
        # MR events without enrichment — TODO: call GitLab MR changes API.
        # Until then, MR-triggered scans only work if the same change also
        # arrives via a push event for the source branch.
        logger.info("MR event not yet enriched, skipping: %s", exc)
        return {
            "status": "deferred",
            "reason": "MR event needs file enrichment (not implemented yet)",
        }

    if not service_changes:
        logger.info(
            "no service in manifest matches repo %s — event dropped",
            event.repo_url,
        )
        return {
            "status": "ignored",
            "reason": f"repo {event.repo_url} not in manifest",
        }

    # 5. Submit each affected service to the coordinator (concurrently).
    # The coordinator serializes internally via its lock; running these in
    # parallel keeps per-webhook latency from scaling linearly with monorepo
    # service count even if submit() grows to do more work later.
    tasks = await asyncio.gather(*(coordinator.submit(sc) for sc in service_changes))

    accepted: list[dict[str, object]] = []
    for sc, task in zip(service_changes, tasks):
        accepted.append(
            {
                "service": sc.service.name,
                "task_id": task.task_id,
                "scan_status": task.status.value,
                "scoped_files": len(sc.scoped_files),
            }
        )
        logger.info(
            "webhook accepted: service=%s task=%s status=%s files=%d",
            sc.service.name,
            task.task_id,
            task.status.value,
            len(sc.scoped_files),
        )

    return {
        "status": "accepted",
        "services_affected": len(accepted),
        "tasks": accepted,
    }
