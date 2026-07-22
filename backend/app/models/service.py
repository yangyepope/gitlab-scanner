"""Service-related models: Service, ServiceGroup, ServiceChange."""
from enum import Enum

from pydantic import BaseModel, ConfigDict

from .event import ChangeEvent


class ServiceType(str, Enum):
    """How the project participates in the service group."""
    SERVICE = "service"   # Independently deployed unit (exposes interfaces)
    LIBRARY = "library"   # Shared code (no interfaces of its own)


class Service(BaseModel):
    """A single service in a service group.

    Code location is described by the (repo_url, ref, path_in_repo) triple
    so this model uniformly covers multi-repo, monorepo, and hybrid layouts.
    See docs/adr/0001-support-both-multirepo-and-monorepo-layouts.md.
    """

    # extra='forbid' catches typos in YAML manifests (e.g. path_in_rebo) loudly
    # instead of silently dropping them and using defaults.
    model_config = ConfigDict(extra="forbid")

    name: str
    repo_url: str
    ref: str = "main"
    path_in_repo: str = "."

    # Language declaration. Can be a single string or a list (multi-language project).
    language: str | list[str] = "unknown"
    framework: str | None = None

    service_type: ServiceType = ServiceType.SERVICE

    # Internal URL used to reach this service from peers (e.g. "http://authz-svc").
    # Used later for cross-service link resolution. Optional at this stage.
    internal_url: str | None = None

    # DAST target base URL (FEAT-033) — the reachable address active DAST
    # engines hit. Distinct from internal_url (a cluster-internal identifier).
    # None → no DAST target; the scope gate refuses to scan this service.
    dast_target_url: str | None = None

    # Multi-project (FEAT-024): which project + manifest group this
    # service belongs to. Populated when the manifest is assembled from the
    # DB; None for a plain YAML-loaded service (single-project back-compat).
    project: str | None = None
    group: str | None = None


class ServiceGroup(BaseModel):
    """A logical group of services that talk to each other.

    See docs/adr/0006-cross-service-tracking-via-manifest.md.
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    services: list[Service]


class ServiceChange(BaseModel):
    """Result of mapping a ChangeEvent onto a service:
    'this code change touched these files of this service'.

    This is the unit of work passed to ScanCoordinator and ScannerFn.
    """

    service: Service
    scoped_files: list[str]    # files filtered to those under service.path_in_repo
    event: ChangeEvent
    # Per-scan opt-in for the AI post-process finding review (DISC-002).
    # None → fall back to settings.AI_FINDING_REVIEW_ENABLED. Set True by
    # the admin /scan trigger so operators can turn review on for one scan
    # without touching global config. Not part of dedup/supersession keys.
    review_findings: bool | None = None

    @property
    def dedup_key(self) -> str:
        """Same service + same SHA = same scan, regardless of how it was triggered.

        Note: keyed by service.name (not repo_url), so monorepo services with the
        same after_sha but different scoped_files are correctly treated independently.
        """
        return f"{self.service.name}@{self.event.after_sha}"

    @property
    def supersession_key(self) -> str | None:
        """Per-service supersession.

        - main branch push: None (never cancelled, runs to completion)
        - MR: keyed by service.name + mr_iid
        - other branch: keyed by service.name + ref
        """
        if self.event.is_main_branch_push:
            return None
        if self.event.mr_iid is not None:
            return f"mr:{self.service.name}#{self.event.mr_iid}"
        return f"branch:{self.service.name}@{self.event.ref}"
