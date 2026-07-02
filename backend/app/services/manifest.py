"""Service group manifest — in-memory container + lookup primitives.

See:
  - docs/adr/0001-support-both-multirepo-and-monorepo-layouts.md
  - docs/adr/0006-cross-service-tracking-via-manifest.md
"""
from __future__ import annotations

from collections import defaultdict

from pydantic import BaseModel, PrivateAttr

from app.models import Service, ServiceGroup


class ManifestValidationError(ValueError):
    """Raised when the manifest's services have an inconsistent layout."""


class ServiceGroupManifest(BaseModel):
    """Holds one or more service groups and exposes lookup helpers."""

    groups: list[ServiceGroup] = []

    # Lazy-built index: repo_url → list[Service]. Built on first access.
    _index: dict[str, list[Service]] | None = PrivateAttr(default=None)

    def services_for_repo(self, repo_url: str) -> list[Service]:
        return self._build_index().get(repo_url, [])

    def all_services(self) -> list[Service]:
        return [s for g in self.groups for s in g.services]

    def find_group_of(self, service: Service) -> ServiceGroup | None:
        for g in self.groups:
            if service in g.services:
                return g
        return None

    def _build_index(self) -> dict[str, list[Service]]:
        if self._index is None:
            idx: dict[str, list[Service]] = defaultdict(list)
            for s in self.all_services():
                idx[s.repo_url].append(s)
            self._index = dict(idx)
        return self._index

    def validate_layout(self) -> None:
        """Check that services sharing a repo have **disjoint** path_in_repo."""
        by_repo: dict[str, list[Service]] = defaultdict(list)
        for service in self.all_services():
            by_repo[service.repo_url].append(service)

        for repo_url, services in by_repo.items():
            if len(services) < 2:
                continue
            paths = [(s.name, _normalize_path(s.path_in_repo)) for s in services]
            for i, (name_a, path_a) in enumerate(paths):
                for name_b, path_b in paths[i + 1:]:
                    if _paths_conflict(path_a, path_b):
                        raise ManifestValidationError(
                            f"services '{name_a}' and '{name_b}' in repo {repo_url} "
                            f"have overlapping path_in_repo: "
                            f"'{path_a or '.'}' vs '{path_b or '.'}'"
                        )


def _normalize_path(p: str) -> str:
    if p in (".", "/", ""):
        return ""
    return p.rstrip("/")


def _paths_conflict(a: str, b: str) -> bool:
    if a == b:
        return True
    if a == "" or b == "":
        return True
    if a.startswith(b + "/") or b.startswith(a + "/"):
        return True
    return False
