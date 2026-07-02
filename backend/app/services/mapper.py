"""Map ChangeEvent → list[ServiceChange] using the service group manifest.

Pure function — no IO, easy to test. Layout-agnostic (multi-repo, monorepo,
hybrid all handled the same way).
"""
from __future__ import annotations

from app.models import ChangeEvent, ServiceChange

from .manifest import ServiceGroupManifest


class ChangeEventNotEnrichedError(ValueError):
    """The event does not carry changed_files yet.

    Push events get changed_files at parse time. MR events do NOT — they
    require a GitLab API call to populate (the 'enrich' step).
    """


def map_to_services(
    event: ChangeEvent,
    manifest: ServiceGroupManifest,
) -> list[ServiceChange]:
    """For one change event, return the affected services + files-per-service.

    Behavior:
      - Repo not in manifest → []
      - Multi-repo (one service in this repo) → [ServiceChange(all files)]
      - Monorepo (N services share repo) → [ServiceChange per service touched]
      - Files outside any service's path_in_repo (e.g. README at repo root)
        are silently dropped

    Raises:
        ChangeEventNotEnrichedError if event.changed_files is None.
    """
    if event.changed_files is None:
        raise ChangeEventNotEnrichedError(
            f"event for {event.repo_url}@{event.after_sha} has changed_files=None; "
            "enrich MR events via GitLab API before mapping"
        )

    candidates = manifest.services_for_repo(event.repo_url)
    if not candidates:
        return []

    result: list[ServiceChange] = []
    for service in candidates:
        scoped = _filter_files_for_service(event.changed_files, service.path_in_repo)
        if scoped:
            result.append(
                ServiceChange(
                    service=service,
                    scoped_files=scoped,
                    event=event,
                )
            )
    return result


def _filter_files_for_service(files: list[str], path_in_repo: str) -> list[str]:
    """Files belonging to a service = those under (or at) its path_in_repo.

    - path_in_repo = "."             → entire repo
    - path_in_repo = "services/a"    → files like "services/a/...", but not
                                       "services/a_alt/..." or "services/aa/..."
    """
    if path_in_repo in (".", "/", ""):
        return list(files)

    prefix = path_in_repo.rstrip("/")
    return [
        f for f in files
        if f == prefix or f.startswith(prefix + "/")
    ]
