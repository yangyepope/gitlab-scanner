"""Tests for GitLab webhook parser."""
import pytest

from app.models import ChangeEvent
from app.services.parser import (
    MalformedPayloadError,
    UnsupportedEventError,
    parse_gitlab_webhook,
)


PUSH_PAYLOAD_MAIN = {
    "object_kind": "push",
    "event_name": "push",
    "before": "abc1234567890abcdef1234567890abcdef12345",
    "after": "def5678901234567890abcdef1234567890abcde",
    "ref": "refs/heads/main",
    "user_id": 4,
    "user_name": "Mike Chen",
    "user_username": "mchen",
    "project_id": 15,
    "project": {
        "id": 15,
        "name": "sts",
        "git_http_url": "http://code.paraview.cn/aigs/middleground/sts.git",
    },
    "commits": [
        {
            "id": "def5678901234567890abcdef1234567890abcde",
            "added": ["src/main/java/Login.java"],
            "modified": ["src/main/java/User.java"],
            "removed": [],
        },
        {
            "id": "111aaaa01234567890abcdef1234567890abcde",
            "added": [],
            "modified": ["src/main/java/User.java", "pom.xml"],
            "removed": ["legacy/Old.java"],
        },
    ],
}


PUSH_PAYLOAD_NEW_BRANCH = {
    "object_kind": "push",
    "ref": "refs/heads/feature/new",
    "before": "0000000000000000000000000000000000000000",
    "after": "abc1234567890abcdef1234567890abcdef12345",
    "user_name": "Mike Chen",
    "user_username": "mchen",
    "project": {
        "id": 15,
        "git_http_url": "http://code.paraview.cn/aigs/middleground/sts.git",
    },
    "commits": [],
}


MR_PAYLOAD_OPEN = {
    "object_kind": "merge_request",
    "user": {"id": 4, "name": "Mike Chen", "username": "mchen"},
    "project": {
        "id": 15,
        "name": "sts",
        "git_http_url": "http://code.paraview.cn/aigs/middleground/sts.git",
    },
    "object_attributes": {
        "iid": 42,
        "source_branch": "feature/login",
        "target_branch": "main",
        "action": "open",
        "state": "opened",
        "last_commit": {
            "id": "fff1234567890abcdef1234567890abcdef12345",
            "message": "Add login flow",
        },
    },
}


# ── Push ───────────────────────────────────────────────────────────────


def test_parse_push_to_main() -> None:
    event = parse_gitlab_webhook(PUSH_PAYLOAD_MAIN)
    assert isinstance(event, ChangeEvent)
    assert event.event_type == "push"
    assert event.ref == "main"
    assert event.project_id == 15
    assert event.after_sha == "def5678901234567890abcdef1234567890abcde"
    assert event.before_sha == "abc1234567890abcdef1234567890abcdef12345"
    assert event.actor == "mchen"
    assert event.is_main_branch_push is True
    assert event.changed_files == sorted(
        {
            "legacy/Old.java",
            "pom.xml",
            "src/main/java/Login.java",
            "src/main/java/User.java",
        }
    )
    assert event.mr_iid is None


def test_parse_push_to_feature_branch_strips_ref_prefix() -> None:
    event = parse_gitlab_webhook(PUSH_PAYLOAD_NEW_BRANCH)
    assert event.ref == "feature/new"
    assert event.is_main_branch_push is False


def test_new_branch_push_has_no_before_sha() -> None:
    event = parse_gitlab_webhook(PUSH_PAYLOAD_NEW_BRANCH)
    assert event.before_sha is None


def test_push_with_no_commits_has_empty_changed_files() -> None:
    event = parse_gitlab_webhook(PUSH_PAYLOAD_NEW_BRANCH)
    assert event.changed_files == []


def test_push_actor_falls_back_to_user_name_when_username_missing() -> None:
    payload = {**PUSH_PAYLOAD_MAIN}
    del payload["user_username"]
    event = parse_gitlab_webhook(payload)
    assert event.actor == "Mike Chen"


# ── MR ────────────────────────────────────────────────────────────────


def test_parse_merge_request_open() -> None:
    event = parse_gitlab_webhook(MR_PAYLOAD_OPEN)
    assert event.event_type == "merge_request"
    assert event.ref == "feature/login"
    assert event.target_branch == "main"
    assert event.mr_iid == 42
    assert event.mr_action == "open"
    assert event.after_sha == "fff1234567890abcdef1234567890abcdef12345"
    assert event.before_sha is None
    assert event.actor == "mchen"
    assert event.changed_files is None


def test_mr_supersession_key_uses_service_and_iid() -> None:
    """supersession_key is on ServiceChange (not on ChangeEvent)."""
    from app.models import Service, ServiceChange

    event = parse_gitlab_webhook(MR_PAYLOAD_OPEN)
    sc = ServiceChange(
        service=Service(name="sts", repo_url=event.repo_url),
        scoped_files=[],
        event=event,
    )
    key = sc.supersession_key
    assert key is not None
    assert "mr:" in key
    assert "#42" in key
    assert "sts" in key


def test_mr_actor_falls_back_to_name_when_username_missing() -> None:
    payload = {**MR_PAYLOAD_OPEN, "user": {"name": "Mike Chen"}}
    event = parse_gitlab_webhook(payload)
    assert event.actor == "Mike Chen"


# ── Errors ────────────────────────────────────────────────────────────


def test_unsupported_event_kind_raises() -> None:
    with pytest.raises(UnsupportedEventError):
        parse_gitlab_webhook({"object_kind": "issue"})


def test_unknown_event_kind_raises() -> None:
    with pytest.raises(UnsupportedEventError):
        parse_gitlab_webhook({})


def test_push_missing_required_field_raises() -> None:
    bad = {**PUSH_PAYLOAD_MAIN}
    del bad["project"]
    with pytest.raises(MalformedPayloadError):
        parse_gitlab_webhook(bad)


def test_mr_missing_last_commit_raises() -> None:
    bad = {
        **MR_PAYLOAD_OPEN,
        "object_attributes": {
            **MR_PAYLOAD_OPEN["object_attributes"],
            "last_commit": {},
        },
    }
    with pytest.raises(MalformedPayloadError):
        parse_gitlab_webhook(bad)


def test_mr_unknown_action_is_unsupported_event() -> None:
    """GitLab adds new MR actions over time. Unscannable ones (approvals etc.)
    should be quietly skipped, not crash with a 500."""
    payload = {
        **MR_PAYLOAD_OPEN,
        "object_attributes": {
            **MR_PAYLOAD_OPEN["object_attributes"],
            "action": "approved",
        },
    }
    with pytest.raises(UnsupportedEventError):
        parse_gitlab_webhook(payload)


def test_mr_brand_new_action_does_not_crash() -> None:
    """A novel MR action GitLab introduces in the future should never crash
    the parser — it just becomes an UnsupportedEventError."""
    payload = {
        **MR_PAYLOAD_OPEN,
        "object_attributes": {
            **MR_PAYLOAD_OPEN["object_attributes"],
            "action": "some_new_action_we_dont_know_about",
        },
    }
    with pytest.raises(UnsupportedEventError):
        parse_gitlab_webhook(payload)


def test_mr_approval_can_omit_branches_without_crashing() -> None:
    """Approval-style MR events may omit source_branch/target_branch in some
    GitLab versions. We bail out at action-check before reading those fields."""
    payload = {
        **MR_PAYLOAD_OPEN,
        "object_attributes": {
            "iid": 42,
            "action": "approved",
            "state": "opened",
            # deliberately no source_branch / target_branch / last_commit
        },
    }
    with pytest.raises(UnsupportedEventError):
        parse_gitlab_webhook(payload)
