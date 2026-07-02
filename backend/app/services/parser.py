"""Parse GitLab webhook payloads into ChangeEvent objects.

Pure function — no IO, no network calls. Easy to test with sample JSON.

For MR events, `changed_files` is left as None. The list of MR-changed files
requires a separate GitLab API call (GET /projects/:id/merge_requests/:iid/changes)
which belongs to an "enrich" step, not parsing.
"""
from typing import Any

from pydantic import ValidationError

from app.models import ChangeEvent

REFS_HEADS_PREFIX = "refs/heads/"

# Only MR actions that represent a *code change* trigger a scan. Approval-style
# events (approve/unapprove a MR) re-use the merge_request webhook type but
# don't change the diff, so we skip them.
SCANNABLE_MR_ACTIONS = {"open", "update", "reopen", "merge"}


class UnsupportedEventError(ValueError):
    """Raised when we receive a webhook for an event type we don't handle."""


class MalformedPayloadError(ValueError):
    """Raised when a payload is missing fields we require."""


def parse_gitlab_webhook(payload: dict[str, Any]) -> ChangeEvent:
    """Parse a GitLab webhook JSON payload into a ChangeEvent.

    Raises:
        UnsupportedEventError: object_kind is not push/merge_request, or the
            MR sub-event (e.g. `approval`) doesn't represent a code change.
        MalformedPayloadError: required fields are missing or invalid.
    """
    object_kind = payload.get("object_kind")
    if object_kind == "push":
        return _parse_push(payload)
    if object_kind == "merge_request":
        return _parse_merge_request(payload)
    raise UnsupportedEventError(
        f"unsupported object_kind: {object_kind!r}"
    )


def _parse_push(payload: dict[str, Any]) -> ChangeEvent:
    try:
        ref = _strip_refs_heads(payload["ref"])
        project = payload["project"]
        project_id = project["id"]
        repo_url = project["git_http_url"]
        after_sha = payload["after"]
    except KeyError as exc:
        raise MalformedPayloadError(
            f"push payload missing required field: {exc.args[0]}"
        ) from exc

    before_sha = payload.get("before")
    if before_sha == "0000000000000000000000000000000000000000":
        # GitLab uses all-zeros to mean "branch did not exist before"
        before_sha = None

    try:
        return ChangeEvent(
            event_type="push",
            project_id=project_id,
            repo_url=repo_url,
            ref=ref,
            after_sha=after_sha,
            before_sha=before_sha,
            changed_files=_collect_push_changed_files(payload),
            actor=_extract_push_actor(payload),
        )
    except ValidationError as exc:
        raise MalformedPayloadError(
            f"push payload failed validation: {exc.errors()}"
        ) from exc


def _parse_merge_request(payload: dict[str, Any]) -> ChangeEvent:
    try:
        project = payload["project"]
        project_id = project["id"]
        repo_url = project["git_http_url"]
        attrs = payload["object_attributes"]
        mr_iid = attrs["iid"]
        action = attrs.get("action")
    except KeyError as exc:
        raise MalformedPayloadError(
            f"merge_request payload missing required field: {exc.args[0]}"
        ) from exc

    # Skip non-code MR sub-events early (approvals, comments, etc.).
    # GitLab uses object_kind="merge_request" for these too but the action
    # field tells us nothing about a diff.
    if action not in SCANNABLE_MR_ACTIONS:
        raise UnsupportedEventError(
            f"merge_request action not scannable: {action!r}"
        )

    # These fields are only guaranteed for code-change MR events.
    try:
        source_branch = attrs["source_branch"]
        target_branch = attrs["target_branch"]
    except KeyError as exc:
        raise MalformedPayloadError(
            f"merge_request payload missing required field: {exc.args[0]}"
        ) from exc

    # last_commit.id is the SHA of the MR source branch's HEAD
    last_commit = attrs.get("last_commit") or {}
    after_sha = last_commit.get("id")
    if not after_sha:
        raise MalformedPayloadError(
            "merge_request payload missing object_attributes.last_commit.id"
        )

    try:
        return ChangeEvent(
            event_type="merge_request",
            project_id=project_id,
            repo_url=repo_url,
            ref=source_branch,
            after_sha=after_sha,
            before_sha=None,
            mr_iid=mr_iid,
            target_branch=target_branch,
            mr_action=action,
            changed_files=None,
            actor=_extract_mr_actor(payload),
        )
    except ValidationError as exc:
        raise MalformedPayloadError(
            f"merge_request payload failed validation: {exc.errors()}"
        ) from exc


def _strip_refs_heads(ref: str) -> str:
    if ref.startswith(REFS_HEADS_PREFIX):
        return ref[len(REFS_HEADS_PREFIX):]
    return ref


def _collect_push_changed_files(payload: dict[str, Any]) -> list[str]:
    files: set[str] = set()
    for commit in payload.get("commits") or []:
        for kind in ("added", "modified", "removed"):
            for path in commit.get(kind) or []:
                files.add(path)
    return sorted(files)


def _extract_push_actor(payload: dict[str, Any]) -> str:
    return (
        payload.get("user_username")
        or payload.get("user_name")
        or "unknown"
    )


def _extract_mr_actor(payload: dict[str, Any]) -> str:
    user = payload.get("user") or {}
    return user.get("username") or user.get("name") or "unknown"
