"""GroupScheduler — Layer 3 of cross-repo dependency handling (task #167).

Given a ServiceGroup (defined in the manifest YAML), this module:

  1. Reads each service's root `pom.xml` via GitLab API (using the shared
     ArtifactDiscovery client). One round trip per service — cheaper than
     waiting until each scan starts and discovering the dependency mid-flight
     (Layer 2's just-in-time discovery, which still works for cross-group
     services or services not listed in the manifest).

  2. Builds a directed graph from each `pom.xml`:
     - **node** = service in the group
     - **edge producer→consumer** = the consumer pom declares a
       `-SNAPSHOT` `<dependency>` on the producer's `groupId:artifactId`

  3. Topologically sorts the graph so producers are scanned **before**
     consumers. Each scan deposits its jars into the shared maven-cache
     volume, so by the time we reach the consumer all its prerequisites
     are pre-built and CodeQL / SpotBugs / AI see complete bytecode.

  4. Submits each scan in order to a `ScanCoordinator`.

Cycle handling:
  - If the graph has a cycle (A→B→A) we log a warning and fall back to
    the original manifest order for the services in the cycle. The
    `max_chain_depth` parameter (default 3) bounds how deep we'll
    propagate cross-repo prerequisites — prevents pathological
    diamond dependencies from deadlocking the scheduler.

Cross-group dependencies:
  - If a consumer's SNAPSHOT dep doesn't match any service in the
    current group, we leave that dep to Layer 2's just-in-time
    `ArtifactDiscovery` (called from scan.py per-scan). This keeps
    Layer 3 focused on "this group's internal build order" rather
    than the whole instance.

API:
  - GroupDependencyGraph.from_pom_texts(poms) — pure, used by tests.
  - GroupDependencyGraph.topological_order() — returns list[Service].
  - GroupScheduler.scan_group(group, change_event) — async, fetches
    poms then submits in topo order to the coordinator.
"""
from __future__ import annotations

import asyncio
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Sequence

from app.models import ChangeEvent, Service, ServiceChange, ServiceGroup
from app.services.coordinator import ScanCoordinator
from app.services.gitlab.artifact_discovery import ArtifactDiscovery

logger = logging.getLogger(__name__)


# ── Lightweight pom.xml fact extraction ────────────────────────────────


@dataclass(frozen=True)
class PomFacts:
    """Just enough pom information to build the dependency graph.

    No interpolation of `${properties}` — Layer 1 has the same caveat.
    Cross-pom validation (e.g. dependency declared in parent's
    dependencyManagement) is intentionally OUT of scope here; we only
    care about direct `-SNAPSHOT` deps because those are the ones that
    cause the silent-failure pain Layer 1 / 2 / 3 address.
    """

    produces: tuple[str, str] | None         # (groupId, artifactId)
    consumes_snapshots: tuple[tuple[str, str], ...]  # tuple of (g, a)


_ARTIFACT_RE = re.compile(r"<artifactId>\s*([^<\s]+)\s*</artifactId>")
_GROUP_RE = re.compile(r"<groupId>\s*([^<\s]+)\s*</groupId>")
_DEP_BLOCK_RE = re.compile(
    r"<dependency>(.*?)</dependency>",
    re.DOTALL,
)


def extract_pom_facts(pom_text: str) -> PomFacts:
    """Pure XML-text → PomFacts. No I/O.

    Mirrors the heuristics used in artifact_discovery._pom_declares_artifact
    (strip <parent>, strip <dependencies>) for the producer side, plus a
    separate regex pass for SNAPSHOT consumers.
    """
    # 1. producer artifactId — look outside <parent>, outside <dependencies>.
    head = pom_text
    cut = head.find("<dependencies")
    if cut >= 0:
        head = head[:cut]
    head_no_parent = re.sub(
        r"<parent>.*?</parent>", "", head, flags=re.DOTALL,
    )
    a_match = _ARTIFACT_RE.search(head_no_parent)
    g_match = _GROUP_RE.search(head_no_parent)

    produces: tuple[str, str] | None = None
    if a_match is not None:
        artifact_id = a_match.group(1).strip()
        # groupId may be inherited from parent — fall back to parent's group
        # rather than dropping the producer entirely.
        if g_match is not None:
            group_id = g_match.group(1).strip()
        else:
            parent_g = re.search(
                r"<parent>.*?<groupId>\s*([^<\s]+)\s*</groupId>",
                pom_text, flags=re.DOTALL,
            )
            group_id = parent_g.group(1).strip() if parent_g else ""
        produces = (group_id, artifact_id)

    # 2. SNAPSHOT consumers — scan inside each <dependency> block.
    consumes: list[tuple[str, str]] = []
    for block in _DEP_BLOCK_RE.findall(pom_text):
        version_match = re.search(
            r"<version>\s*([^<\s]+)\s*</version>", block,
        )
        if version_match is None:
            continue
        version = version_match.group(1).strip()
        if not version.endswith("-SNAPSHOT"):
            continue
        dep_g = _GROUP_RE.search(block)
        dep_a = _ARTIFACT_RE.search(block)
        if dep_g and dep_a:
            consumes.append((dep_g.group(1).strip(), dep_a.group(1).strip()))

    return PomFacts(produces=produces, consumes_snapshots=tuple(consumes))


# ── DAG + topo sort ────────────────────────────────────────────────────


@dataclass
class GroupDependencyGraph:
    """Builds + sorts the producer→consumer DAG for one ServiceGroup."""

    services: list[Service]
    # producer (group, artifact) → service name
    producers: dict[tuple[str, str], str] = field(default_factory=dict)
    # service name → set of producer service names it depends on
    deps: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    # SNAPSHOT deps that don't match any service in the group (cross-group)
    external_deps: dict[str, list[tuple[str, str]]] = field(
        default_factory=lambda: defaultdict(list),
    )

    @classmethod
    def from_pom_texts(
        cls,
        services: Sequence[Service],
        pom_texts: dict[str, str | None],
    ) -> "GroupDependencyGraph":
        """Build the graph. `pom_texts` is `service_name → pom.xml | None`
        (None when pom not available, e.g. fetch failed)."""
        graph = cls(services=list(services))

        # Pass 1: index every service's `produces`.
        facts_by_service: dict[str, PomFacts] = {}
        for svc in services:
            text = pom_texts.get(svc.name)
            if not text:
                continue
            facts = extract_pom_facts(text)
            facts_by_service[svc.name] = facts
            if facts.produces is not None:
                # Last writer wins if two services declare the same
                # (group, artifact) — log a warning so the operator notices.
                existing = graph.producers.get(facts.produces)
                if existing is not None and existing != svc.name:
                    logger.warning(
                        "group_scheduler: %s and %s both produce %s — "
                        "duplicate manifest entries?",
                        existing, svc.name, ":".join(facts.produces),
                    )
                graph.producers[facts.produces] = svc.name

        # Pass 2: resolve consumes → edges, or external_deps.
        for svc in services:
            facts = facts_by_service.get(svc.name)
            if facts is None:
                continue
            for dep in facts.consumes_snapshots:
                producer_name = graph.producers.get(dep)
                if producer_name and producer_name != svc.name:
                    graph.deps[svc.name].add(producer_name)
                else:
                    graph.external_deps[svc.name].append(dep)
        return graph

    def topological_order(self, *, max_chain_depth: int = 3) -> list[Service]:
        """Kahn's algorithm. Manifest order breaks ties (deterministic).

        On cycle: log a warning naming the cycle's services and append
        them in manifest order. `max_chain_depth` caps the propagation
        depth — any service deeper than that is also flagged and
        emitted in manifest order.
        """
        name_to_service: dict[str, Service] = {s.name: s for s in self.services}
        # in-degree
        in_deg: dict[str, int] = {s.name: 0 for s in self.services}
        for consumer, prods in self.deps.items():
            in_deg[consumer] = len(prods)
        # adjacency producer → consumers
        rev: dict[str, list[str]] = defaultdict(list)
        for consumer, prods in self.deps.items():
            for p in prods:
                rev[p].append(consumer)
        # Initial ready set — preserve manifest order
        ready: list[str] = [s.name for s in self.services if in_deg[s.name] == 0]

        depth: dict[str, int] = {n: 0 for n in ready}
        ordered: list[str] = []
        while ready:
            n = ready.pop(0)
            ordered.append(n)
            if depth.get(n, 0) >= max_chain_depth:
                logger.warning(
                    "group_scheduler: %s reached max_chain_depth=%d — "
                    "downstream consumers won't be re-ordered through it",
                    n, max_chain_depth,
                )
                continue
            for consumer in rev.get(n, []):
                in_deg[consumer] -= 1
                if in_deg[consumer] == 0:
                    depth[consumer] = depth.get(n, 0) + 1
                    ready.append(consumer)

        # Cycle survivors — anything still with in_deg > 0
        leftover = [n for n, d in in_deg.items() if d > 0 and n not in ordered]
        if leftover:
            logger.warning(
                "group_scheduler: dependency cycle detected involving %s — "
                "falling back to manifest order for the cycle",
                ", ".join(sorted(leftover)),
            )
            for name in (s.name for s in self.services if s.name in leftover):
                ordered.append(name)

        return [name_to_service[n] for n in ordered if n in name_to_service]


# ── Scheduler — fetch poms, build graph, submit in order ────────────────


class GroupScheduler:
    """Orchestrates scan_group(): poms → DAG → submit in topo order."""

    def __init__(
        self,
        coordinator: ScanCoordinator,
        discovery: ArtifactDiscovery,
    ) -> None:
        self._coordinator = coordinator
        self._discovery = discovery

    async def scan_group(
        self,
        group: ServiceGroup,
        event: ChangeEvent,
        *,
        max_chain_depth: int = 3,
    ) -> list[str]:
        """Fetch each service's pom, sort, submit. Returns the
        service-name order actually scanned (post-topo)."""
        pom_texts: dict[str, str | None] = {}
        # Fetch poms in parallel — they're small and independent.
        results = await asyncio.gather(
            *(self._fetch_pom(svc) for svc in group.services),
            return_exceptions=True,
        )
        for svc, result in zip(group.services, results):
            if isinstance(result, BaseException):
                logger.warning(
                    "group_scheduler: fetch pom for %s failed: %r",
                    svc.name, result,
                )
                pom_texts[svc.name] = None
            else:
                pom_texts[svc.name] = result

        graph = GroupDependencyGraph.from_pom_texts(
            group.services, pom_texts,
        )
        ordered = graph.topological_order(max_chain_depth=max_chain_depth)
        logger.info(
            "group_scheduler: group=%s order=%s external_deps=%d",
            group.name, [s.name for s in ordered],
            sum(len(v) for v in graph.external_deps.values()),
        )

        # Submit each service in turn, awaiting completion before the
        # next so producers populate the maven-cache for consumers.
        for svc in ordered:
            sc = ServiceChange(
                service=svc,
                scoped_files=[],   # group scan: scan everything under path_in_repo
                event=event,
            )
            task = await self._coordinator.submit(sc)
            # Wait for the coordinator's async task to finish
            # (`submit` returns immediately after scheduling).
            await self._coordinator.wait_all()
            logger.info(
                "group_scheduler: %s finished status=%s",
                svc.name, task.status.value,
            )
        return [s.name for s in ordered]

    async def _fetch_pom(self, svc: Service) -> str | None:
        """Read the service's root pom.xml from GitLab. Returns None on
        error — graph builder tolerates missing entries."""
        # Reuse ArtifactDiscovery's protected fetch helper. It already
        # has the GitLab token + retry semantics we need.
        # `path_in_repo` may be ".", in which case the pom is at root.
        rel = (svc.path_in_repo or ".").strip("./")
        pom_path = "pom.xml" if not rel else f"{rel}/pom.xml"
        # We need an httpx client; ArtifactDiscovery owns it.
        # The simplest path: piggyback on its public method by
        # asking for the producer of the service's own coordinates.
        # But we don't know the artifact yet. So bypass:
        # call the private fetch helper directly (single-process,
        # we control the call site).
        import httpx
        client = httpx.AsyncClient(timeout=self._discovery._timeout)
        try:
            # Resolve project id from repo_url path. GitLab project lookup
            # by full path: `GET /projects/{url-encoded path}`.
            from urllib.parse import quote
            project_path = _project_path_from_repo_url(svc.repo_url)
            if project_path is None:
                return None
            url = f"{self._discovery._base}/api/v4/projects/{quote(project_path, safe='')}"
            resp = await client.get(
                url, headers=self._discovery._headers(),
            )
            if resp.status_code != 200:
                return None
            project = resp.json()
            return await self._discovery._fetch_file(
                client, project["id"], pom_path, svc.ref,
            )
        finally:
            await client.aclose()


def _project_path_from_repo_url(repo_url: str) -> str | None:
    """Best-effort `https://gitlab.example.com/group/project.git` →
    `group/project`. Returns None if the URL doesn't parse."""
    from urllib.parse import urlparse
    p = urlparse(repo_url)
    if not p.path:
        return None
    path = p.path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    return path or None
