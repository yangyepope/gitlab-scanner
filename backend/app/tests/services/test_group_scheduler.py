"""Tests for GroupScheduler — Layer 3 topological scheduler (task #167)."""
from __future__ import annotations

import pytest

from app.models import Service, ServiceGroup
from app.services.group_scheduler import (
    GroupDependencyGraph,
    PomFacts,
    extract_pom_facts,
)


def _svc(name: str) -> Service:
    return Service(
        name=name,
        repo_url=f"https://gitlab.test/aigs-security/{name}.git",
    )


# ── PomFacts extraction ──────────────────────────────────────────────


def test_extract_pom_facts_basic_producer() -> None:
    pom = """<project>
        <groupId>com.x</groupId>
        <artifactId>tap-client</artifactId>
        <version>1.0.0-SNAPSHOT</version>
    </project>"""
    facts = extract_pom_facts(pom)
    assert facts.produces == ("com.x", "tap-client")
    assert facts.consumes_snapshots == ()


def test_extract_pom_facts_inherits_group_from_parent() -> None:
    pom = """<project>
        <parent>
            <groupId>com.x</groupId>
            <artifactId>x-parent</artifactId>
        </parent>
        <artifactId>common-auth</artifactId>
    </project>"""
    facts = extract_pom_facts(pom)
    assert facts.produces == ("com.x", "common-auth")


def test_extract_pom_facts_consumer_finds_snapshot_deps() -> None:
    pom = """<project>
        <groupId>com.x</groupId>
        <artifactId>tenant-manager</artifactId>
        <dependencies>
            <dependency>
                <groupId>com.x</groupId>
                <artifactId>tap-client</artifactId>
                <version>1.0.0-SNAPSHOT</version>
            </dependency>
            <dependency>
                <groupId>org.springframework</groupId>
                <artifactId>spring-core</artifactId>
                <version>6.1.0</version>
            </dependency>
        </dependencies>
    </project>"""
    facts = extract_pom_facts(pom)
    assert facts.produces == ("com.x", "tenant-manager")
    assert facts.consumes_snapshots == (("com.x", "tap-client"),)


def test_extract_pom_facts_skips_dep_without_version() -> None:
    """Dependencies inheriting version from parent's dependencyManagement
    have no <version> tag in the child pom — we skip those (consistent
    with dependency_analyzer.py's Layer 1 behavior)."""
    pom = """<project>
        <artifactId>p</artifactId>
        <dependencies>
            <dependency>
                <groupId>com.x</groupId>
                <artifactId>q</artifactId>
            </dependency>
        </dependencies>
    </project>"""
    facts = extract_pom_facts(pom)
    assert facts.consumes_snapshots == ()


# ── GroupDependencyGraph ─────────────────────────────────────────────


def test_graph_topo_sort_simple_producer_consumer() -> None:
    """tap-client (no deps) must come before tenant-manager (consumer)."""
    poms = {
        "tap-client": """<project>
            <groupId>com.x</groupId>
            <artifactId>tap-client</artifactId>
            <version>1.0.0-SNAPSHOT</version>
        </project>""",
        "tenant-manager": """<project>
            <groupId>com.x</groupId>
            <artifactId>tenant-manager</artifactId>
            <dependencies>
                <dependency>
                    <groupId>com.x</groupId>
                    <artifactId>tap-client</artifactId>
                    <version>1.0.0-SNAPSHOT</version>
                </dependency>
            </dependencies>
        </project>""",
    }
    # NOTE: manifest order is INTENTIONALLY consumer-first to verify the
    # sort flips it.
    services = [_svc("tenant-manager"), _svc("tap-client")]
    graph = GroupDependencyGraph.from_pom_texts(services, poms)
    order = [s.name for s in graph.topological_order()]
    assert order == ["tap-client", "tenant-manager"]


def test_graph_topo_chain() -> None:
    """common-core → common-auth → tap-client → tenant-manager."""
    poms = {
        "common-core": """<project>
            <groupId>com.x</groupId>
            <artifactId>common-core</artifactId>
        </project>""",
        "common-auth": """<project>
            <groupId>com.x</groupId>
            <artifactId>common-auth</artifactId>
            <dependencies>
                <dependency>
                    <groupId>com.x</groupId>
                    <artifactId>common-core</artifactId>
                    <version>1.0.0-SNAPSHOT</version>
                </dependency>
            </dependencies>
        </project>""",
        "tap-client": """<project>
            <groupId>com.x</groupId>
            <artifactId>tap-client</artifactId>
            <dependencies>
                <dependency>
                    <groupId>com.x</groupId>
                    <artifactId>common-auth</artifactId>
                    <version>1.0.0-SNAPSHOT</version>
                </dependency>
            </dependencies>
        </project>""",
        "tenant-manager": """<project>
            <groupId>com.x</groupId>
            <artifactId>tenant-manager</artifactId>
            <dependencies>
                <dependency>
                    <groupId>com.x</groupId>
                    <artifactId>tap-client</artifactId>
                    <version>1.0.0-SNAPSHOT</version>
                </dependency>
            </dependencies>
        </project>""",
    }
    # Manifest order shuffled — sort must flatten to chain.
    services = [
        _svc("tenant-manager"), _svc("tap-client"),
        _svc("common-auth"), _svc("common-core"),
    ]
    graph = GroupDependencyGraph.from_pom_texts(services, poms)
    order = [s.name for s in graph.topological_order()]
    assert order == ["common-core", "common-auth", "tap-client", "tenant-manager"]


def test_graph_records_external_dep_when_producer_not_in_group() -> None:
    """SNAPSHOT dep on an artifact NOT in the group → external_deps,
    not an edge. Layer 2 (artifact_discovery) handles cross-group."""
    poms = {
        "tenant-manager": """<project>
            <groupId>com.x</groupId>
            <artifactId>tenant-manager</artifactId>
            <dependencies>
                <dependency>
                    <groupId>com.elsewhere</groupId>
                    <artifactId>weather-sdk</artifactId>
                    <version>2.0-SNAPSHOT</version>
                </dependency>
            </dependencies>
        </project>""",
    }
    services = [_svc("tenant-manager")]
    graph = GroupDependencyGraph.from_pom_texts(services, poms)
    assert graph.external_deps["tenant-manager"] == [
        ("com.elsewhere", "weather-sdk"),
    ]
    assert graph.deps["tenant-manager"] == set()


def test_graph_handles_missing_pom() -> None:
    """A service whose pom failed to fetch is silently included at the
    head (no constraints from it, no dependencies on it)."""
    poms = {"a": None, "b": "<project><artifactId>b</artifactId></project>"}
    order = [s.name for s in
             GroupDependencyGraph
             .from_pom_texts([_svc("a"), _svc("b")], poms)
             .topological_order()]
    assert set(order) == {"a", "b"}


def test_graph_cycle_warned_not_deadlocked(caplog) -> None:
    """A ↔ B cycle: emit warning, fall back to manifest order, no hang."""
    poms = {
        "a": """<project>
            <groupId>com.x</groupId>
            <artifactId>a</artifactId>
            <dependencies>
                <dependency>
                    <groupId>com.x</groupId>
                    <artifactId>b</artifactId>
                    <version>1-SNAPSHOT</version>
                </dependency>
            </dependencies>
        </project>""",
        "b": """<project>
            <groupId>com.x</groupId>
            <artifactId>b</artifactId>
            <dependencies>
                <dependency>
                    <groupId>com.x</groupId>
                    <artifactId>a</artifactId>
                    <version>1-SNAPSHOT</version>
                </dependency>
            </dependencies>
        </project>""",
    }
    services = [_svc("a"), _svc("b")]
    import logging
    with caplog.at_level(logging.WARNING):
        order = [s.name for s in
                 GroupDependencyGraph
                 .from_pom_texts(services, poms)
                 .topological_order()]
    assert set(order) == {"a", "b"}
    assert any("cycle" in r.message.lower() for r in caplog.records)


def test_graph_deterministic_tie_break_uses_manifest_order() -> None:
    """Two independent services (no edge between them): manifest order
    decides — important for reproducibility across runs."""
    poms = {
        "z": "<project><artifactId>z</artifactId></project>",
        "a": "<project><artifactId>a</artifactId></project>",
    }
    services = [_svc("z"), _svc("a")]  # z first in manifest
    order = [s.name for s in
             GroupDependencyGraph
             .from_pom_texts(services, poms)
             .topological_order()]
    assert order == ["z", "a"]
