"""Tests for CrossServiceResolver + AIEngine cross-service scope extension.

Per ADR-0015 §6: when an interface in service A calls a Feign client
that targets service B, the AI scope should include B's handler code.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from textwrap import dedent

import json

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import (
    Base,
    ServiceFeignInterfaceRow,
    ServiceFeignMethodRow,
    ServiceInterfaceRow,
    make_sqlite_engine,
)
from app.services.engines import AIEngine, CompletionResult
from app.services.engines.ai import CrossServiceResolver, OWASP_API01_BOLA


@pytest_asyncio.fixture
async def session_factory():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    yield factory
    await engine.dispose()


# ── DB fixtures ─────────────────────────────────────────────────────


async def _setup_tap_tenant_client(session: AsyncSession) -> int:
    """Insert a Feign interface for TenantClient with two methods."""
    feign = ServiceFeignInterfaceRow(
        service_name="tap",
        interface_fqn="com.paraview.aam.tap.client.TenantClient",
        target_service="tap",
        base_url="${service.url.tap:}",
        resolution="variable",
        file_path="tap-client/TenantClient.java",
        line_number=10,
        extracted_at=datetime.now(),
    )
    session.add(feign)
    await session.flush()

    session.add_all([
        ServiceFeignMethodRow(
            interface_id=feign.id,
            http_method="GET",
            path="/tenant/enable/list",
            handler_method="listEnableTenant",
            line_number=20,
        ),
        ServiceFeignMethodRow(
            interface_id=feign.id,
            http_method="POST",
            path="/tenant/notify",
            handler_method="notifyTenant",
            line_number=30,
        ),
    ])
    return feign.id


async def _insert_target_handler(
    session: AsyncSession, *,
    service_name: str = "tap",
    http_method: str = "GET",
    path: str = "/tenant/enable/list",
    handler: str = "com.paraview.aam.tap.controller.TenantController.listEnable",
    file_path: str = "tap-web/src/main/java/com/paraview/aam/tap/controller/TenantController.java",
    line_number: int = 50,
) -> int:
    row = ServiceInterfaceRow(
        service_name=service_name,
        http_method=http_method,
        path=path,
        handler=handler,
        file_path=file_path,
        line_number=line_number,
        source="code",
        extracted_at=datetime.now(),
    )
    session.add(row)
    await session.flush()
    return row.id


# ── CrossServiceResolver — basic detection ─────────────────────────


async def test_resolve_finds_feign_call(session_factory) -> None:
    """Code containing `TenantClient.listEnableTenant(` should resolve to
    the matching service_interfaces row in tap."""
    async with session_factory() as session:
        await _setup_tap_tenant_client(session)
        target_id = await _insert_target_handler(session)
        await session.commit()

    code = """
        public class SomeService {
            @Autowired
            private TenantClient tenantClient;

            public void sync() {
                tenantClient.listEnableTenant();
            }
        }
    """

    resolver = CrossServiceResolver(session_factory)
    targets = await resolver.resolve(code=code, current_service="resource")
    assert len(targets) == 1
    [t] = targets
    assert t.source_service == "resource"
    assert t.target_service == "tap"
    assert t.target_interface.id == target_id
    assert t.via_feign_interface == "com.paraview.aam.tap.client.TenantClient"
    assert t.via_method == "listEnableTenant"


async def test_resolve_skips_self_calls(session_factory) -> None:
    """If the current_service IS the target_service, we don't recurse
    into the same service via cross-service path."""
    async with session_factory() as session:
        await _setup_tap_tenant_client(session)
        await _insert_target_handler(session)
        await session.commit()

    code = "tenantClient.listEnableTenant();"
    resolver = CrossServiceResolver(session_factory)
    # current_service = tap → would be a self-call
    targets = await resolver.resolve(code=code, current_service="tap")
    assert targets == []


async def test_resolve_no_match_when_code_lacks_feign_call(
    session_factory,
) -> None:
    """Code that doesn't reference any known Feign interface yields []."""
    async with session_factory() as session:
        await _setup_tap_tenant_client(session)
        await _insert_target_handler(session)
        await session.commit()

    code = "// nothing relevant\nclass X { void y() {} }"
    resolver = CrossServiceResolver(session_factory)
    targets = await resolver.resolve(code=code, current_service="resource")
    assert targets == []


async def test_resolve_no_match_when_target_interface_not_extracted(
    session_factory,
) -> None:
    """Feign client referenced but no matching service_interfaces row →
    debug log, empty result."""
    async with session_factory() as session:
        await _setup_tap_tenant_client(session)
        # NOTE: no _insert_target_handler — target not in service_interfaces
        await session.commit()

    code = "tenantClient.listEnableTenant();"
    resolver = CrossServiceResolver(session_factory)
    targets = await resolver.resolve(code=code, current_service="resource")
    assert targets == []


async def test_resolve_dedup_when_same_target_called_multiple_times(
    session_factory,
) -> None:
    """If A's code calls listEnableTenant() in 3 places, target appears once."""
    async with session_factory() as session:
        await _setup_tap_tenant_client(session)
        await _insert_target_handler(session)
        await session.commit()

    code = """
        tenantClient.listEnableTenant();
        // ...later...
        tenantClient.listEnableTenant(  /* with newline */
        );
        // and again
        Response<?> r = tenantClient.listEnableTenant();
    """
    resolver = CrossServiceResolver(session_factory)
    targets = await resolver.resolve(code=code, current_service="resource")
    assert len(targets) == 1


async def test_resolve_caps_at_max_targets(session_factory) -> None:
    """If many Feign methods are called, cap at max_targets_per_scope."""
    async with session_factory() as session:
        await _setup_tap_tenant_client(session)
        # Insert 2 target handlers (matching both methods)
        await _insert_target_handler(
            session, http_method="GET", path="/tenant/enable/list",
            line_number=50,
        )
        await _insert_target_handler(
            session, http_method="POST", path="/tenant/notify",
            line_number=70,
        )
        await session.commit()

    code = """
        tenantClient.listEnableTenant();
        tenantClient.notifyTenant(payload);
    """
    resolver = CrossServiceResolver(session_factory, max_targets_per_scope=1)
    targets = await resolver.resolve(code=code, current_service="resource")
    assert len(targets) == 1


async def test_resolve_word_boundary_avoids_false_matches(
    session_factory,
) -> None:
    """`MyTenantClient.x()` should NOT match `TenantClient.x()` — `\\b`
    word boundary in the regex prevents the substring `tenantClient` from
    matching inside `myTenantClient` (both surrounded by word chars)."""
    async with session_factory() as session:
        await _setup_tap_tenant_client(session)
        await _insert_target_handler(session)
        await session.commit()

    code = "myTenantClient.listEnableTenant();  // not the real TenantClient"
    resolver = CrossServiceResolver(session_factory)
    targets = await resolver.resolve(code=code, current_service="resource")
    assert len(targets) == 0


async def test_resolve_empty_code(session_factory) -> None:
    resolver = CrossServiceResolver(session_factory)
    targets = await resolver.resolve(code="", current_service="x")
    assert targets == []


async def test_resolve_no_feign_inventory(session_factory) -> None:
    """No Feign interfaces registered at all → empty result, no crash."""
    code = "tenantClient.listEnableTenant();"
    resolver = CrossServiceResolver(session_factory)
    targets = await resolver.resolve(code=code, current_service="resource")
    assert targets == []


# ── AIEngine integration — scope extension end-to-end ──────────────


class _StubClient:
    """Captures (system, user) of every LLM call so we can inspect prompts."""

    def __init__(self, response_text: str = '{"findings": []}') -> None:
        self.response_text = response_text
        self.calls: list[dict] = []

    def is_configured(self) -> bool:
        return True

    async def complete(
        self, *, system: str, user: str, model: str | None = None
    ) -> CompletionResult:
        self.calls.append({"system": system, "user": user, "model": model})
        return CompletionResult(text=self.response_text)


def _write_source_caller(code_root: Path) -> None:
    """Source service's controller — calls TenantClient.listEnableTenant()."""
    code = dedent("""
        package com.x;
        @RestController
        @RequestMapping("/api/sync")
        public class SyncController {
            @Autowired
            private TenantClient tenantClient;

            @PostMapping("/run")
            public void run() {
                tenantClient.listEnableTenant();
            }
        }
    """).lstrip()
    (code_root / "SyncController.java").write_text(code, encoding="utf-8")


def _write_target_handler(code_root: Path, file_path: str) -> str:
    """Target service's controller — the handler the Feign call lands on."""
    code = dedent("""
        package com.paraview.aam.tap.controller;
        @RestController
        public class TenantController {
            @GetMapping("/tenant/enable/list")
            public List<Tenant> listEnable() {
                // BUG: no tenant scoping
                return repo.findAll();
            }
        }
    """).lstrip()
    abs_path = code_root / file_path
    abs_path.parent.mkdir(parents=True, exist_ok=True)
    abs_path.write_text(code, encoding="utf-8")
    return code


async def _insert_caller_interface(session: AsyncSession) -> int:
    row = ServiceInterfaceRow(
        service_name="resource",
        http_method="POST",
        path="/api/sync/run",
        handler="com.x.SyncController.run",
        file_path="SyncController.java",
        line_number=8,
        source="code",
        extracted_at=datetime.now(),
    )
    session.add(row)
    await session.flush()
    return row.id


async def test_ai_engine_extends_scope_with_cross_service_target(
    tmp_path: Path, session_factory,
) -> None:
    """Source caller's Feign call → target's handler code in LLM prompt."""
    target_file = (
        "tap-web/src/main/java/com/paraview/aam/tap/controller/"
        "TenantController.java"
    )
    target_code = _write_target_handler(tmp_path, target_file)
    _write_source_caller(tmp_path)

    async with session_factory() as session:
        await _setup_tap_tenant_client(session)
        await _insert_target_handler(session, file_path=target_file)
        caller_id = await _insert_caller_interface(session)
        await session.commit()

    client = _StubClient()
    engine = AIEngine(
        client=client,
        session_factory=session_factory,
        categories=[OWASP_API01_BOLA],
        enable_cross_service=True,
    )
    result = await engine.scan(tmp_path, service_name="resource")

    assert result.status == "ok"
    assert len(client.calls) == 1
    prompt = client.calls[0]["user"]
    # Marker proves _extend_with_cross_service ran
    assert "═══ CROSS-SERVICE TARGET ═══" in prompt
    # Provenance line names the Feign edge
    assert "resource → tap via " in prompt
    assert "TenantClient.listEnableTenant" in prompt
    # And the target handler's actual code is inlined
    assert "no tenant scoping" in prompt
    assert "return repo.findAll();" in target_code  # sanity


async def test_ai_engine_disabled_cross_service_keeps_scope_local(
    tmp_path: Path, session_factory,
) -> None:
    """enable_cross_service=False → target code MUST NOT appear in prompt."""
    target_file = "tap-web/.../TenantController.java"
    _write_target_handler(tmp_path, target_file)
    _write_source_caller(tmp_path)

    async with session_factory() as session:
        await _setup_tap_tenant_client(session)
        await _insert_target_handler(session, file_path=target_file)
        await _insert_caller_interface(session)
        await session.commit()

    client = _StubClient()
    engine = AIEngine(
        client=client,
        session_factory=session_factory,
        categories=[OWASP_API01_BOLA],
        enable_cross_service=False,
    )
    result = await engine.scan(tmp_path, service_name="resource")

    assert result.status == "ok"
    assert len(client.calls) == 1
    prompt = client.calls[0]["user"]
    assert "CROSS-SERVICE TARGET" not in prompt
    assert "no tenant scoping" not in prompt


async def test_ai_engine_resolver_failure_falls_back_to_local_scope(
    tmp_path: Path, session_factory,
) -> None:
    """If CrossServiceResolver throws, AIEngine logs + continues local-only."""
    _write_source_caller(tmp_path)
    async with session_factory() as session:
        await _setup_tap_tenant_client(session)
        await _insert_caller_interface(session)
        await session.commit()

    class _BoomResolver:
        async def resolve(self, **_kwargs):
            raise RuntimeError("simulated DB outage")

    client = _StubClient(response_text=json.dumps({
        "findings": [{
            "rule_id": "ai/owasp_api01_bola/missing_check",
            "severity": "HIGH",
            "line_number": 10,
            "message": "no ownership check",
        }]
    }))
    engine = AIEngine(
        client=client,
        session_factory=session_factory,
        categories=[OWASP_API01_BOLA],
        cross_service=_BoomResolver(),
        enable_cross_service=True,
    )
    result = await engine.scan(tmp_path, service_name="resource")

    # Scan completes and the source-local finding is still attributed
    assert result.status == "ok"
    assert len(result.findings) == 1
    [f] = result.findings
    assert f.rule_id == "ai/owasp_api01_bola/missing_check"

    # Cross-service block must NOT be present in the prompt
    assert "CROSS-SERVICE TARGET" not in client.calls[0]["user"]


async def test_ai_engine_finding_keeps_source_interface_id(
    tmp_path: Path, session_factory,
) -> None:
    """A finding from a cross-service-extended scope is still attributed to
    the SOURCE interface (the one being scanned), not the target. The N:M
    link table is where target-attribution will land in a separate path."""
    target_file = "tap-web/TenantController.java"
    _write_target_handler(tmp_path, target_file)
    _write_source_caller(tmp_path)

    async with session_factory() as session:
        await _setup_tap_tenant_client(session)
        await _insert_target_handler(session, file_path=target_file)
        caller_id = await _insert_caller_interface(session)
        await session.commit()

    client = _StubClient(response_text=json.dumps({
        "findings": [{
            "rule_id": "ai/owasp_api01_bola/cross_service_chain",
            "severity": "HIGH",
            "line_number": 12,
            "message": "unscoped read via Feign callee",
        }]
    }))
    engine = AIEngine(
        client=client,
        session_factory=session_factory,
        categories=[OWASP_API01_BOLA],
        enable_cross_service=True,
    )
    result = await engine.scan(tmp_path, service_name="resource")

    [f] = result.findings
    assert f.interface_id == caller_id
    assert f.file_path == "SyncController.java"
