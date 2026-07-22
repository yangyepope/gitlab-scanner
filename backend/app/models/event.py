"""ChangeEvent — normalized GitLab webhook event."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

MAIN_BRANCH_NAMES = ("main", "master")

# Common MR actions GitLab is known to emit. Kept as documentation only —
# the field below uses `str` so that newer/unknown GitLab actions don't
# cause a Pydantic ValidationError → 500 → GitLab retry storm.
KNOWN_MR_ACTIONS = (
    "open", "update", "reopen", "merge", "close",
    "approved", "unapproved",
    "approval", "unapproval",
    "merge_when_pipeline_succeeds",
)


class ChangeEvent(BaseModel):
    """A normalized representation of a GitLab webhook event that may trigger a scan."""

    event_type: Literal["push", "merge_request"]

    # repo identification
    project_id: int
    repo_url: str

    # ref information
    # For push: branch name (e.g. "main", "feature/login")
    # For MR:   source branch (where the developer's code lives)
    ref: str

    # commit SHA being scanned
    # For push: the post-push HEAD on the branch
    # For MR:   last commit on the MR source branch
    after_sha: str

    # previous SHA, only populated for push events (where GitLab tells us)
    # For MR: None — diff base needs separate computation against target_branch
    before_sha: str | None = None

    # MR-specific fields (None for push events)
    mr_iid: int | None = None
    target_branch: str | None = None
    # Kept as free-form string — GitLab adds new actions over time. Validation
    # is the parser's job (it filters which actions cause a real scan).
    mr_action: str | None = None

    # Changed file paths, relative to repo root.
    # For push: extracted from commits[].added/modified/removed
    # For MR:   None at parse time (requires GitLab API call to enrich)
    changed_files: list[str] | None = None

    # Actor (GitLab username of the person who triggered the event)
    actor: str

    triggered_at: datetime = Field(default_factory=datetime.now)

    # True = 控制台 /admin/scan 合成的事件(非真实 GitLab webhook)。
    # 手动触发也复用 event_type='push' 以匹配调度逻辑,故不能靠 event_type
    # 区分手动/自动;由本标记显式判定:trigger_type = 'manual' if manual else event_type。
    manual: bool = False

    @property
    def is_main_branch_push(self) -> bool:
        return self.event_type == "push" and self.ref in MAIN_BRANCH_NAMES
