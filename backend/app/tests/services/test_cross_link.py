"""Tests for compute_cross_links + upsert_outbound_calls (cross-service topology)."""
from __future__ import annotations

from datetime import datetime

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import (
    Base,
    CrossServiceLinkRow,
    ServiceInterfaceRow,
    ServiceRecordRow,
    make_sqlite_engine,
)
from app.services.cross_link import compute_cross_links, detect_app_name
from app.services.extractors import upsert_interfaces, upsert_outbound_calls
from app.services.extractors.base import (
    ExtractedInterface,
    ExtractedOutboundCall,
)


@pytest_asyncio.fixture
async def session() -> AsyncSession:  # type: ignore[misc]
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as s:
        yield s
    await engine.dispose()


def _iface(method: str, path: str) -> ExtractedInterface:
    return ExtractedInterface(http_method=method, path=path)


def _feign_call(host: str, method: str, path: str) -> ExtractedOutboundCall:
    return ExtractedOutboundCall(
        kind="feign", target_host=host, target_path=path,
        http_method=method, resolution="literal", confidence="high",
        file_path="Svc.java", line_number=10,
    )


def _raw_call(host: str | None, method: str, path: str) -> ExtractedOutboundCall:
    return ExtractedOutboundCall(
        kind="resttemplate", target_host=host, target_path=path,
        http_method=method, resolution="literal", confidence="medium",
        file_path="Svc.java", line_number=20,
    )


async def _expose(session: AsyncSession, service: str, ifaces, project="default"):
    await upsert_interfaces(
        session, service_name=service, sha="s1", interfaces=ifaces, project=project,
    )


async def _outbound(session: AsyncSession, service: str, calls, project="default"):
    await upsert_outbound_calls(
        session, service_name=service, sha="s1", calls=calls, project=project,
    )


async def _links(session: AsyncSession) -> list[CrossServiceLinkRow]:
    return list((await session.scalars(select(CrossServiceLinkRow))).all())


# ── happy paths ──────────────────────────────────────────────────────


async def test_feign_edge_created(session: AsyncSession) -> None:
    await _expose(session, "tap", [_iface("GET", "/tenant/enable/list")])
    await _outbound(session, "gateway", [_feign_call("tap", "GET", "/tenant/enable/list")])
    await session.commit()

    report = await compute_cross_links(session, project="default")
    await session.commit()

    assert report.linked == 1
    links = await _links(session)
    assert len(links) == 1
    assert links[0].confidence == "high"


async def test_raw_http_template_path_match(session: AsyncSession) -> None:
    await _expose(session, "tap", [_iface("GET", "/tenant/{id}")])
    # concrete path /tenant/123 must match templated /tenant/{id}
    await _outbound(session, "gateway", [_raw_call("tap", "GET", "/tenant/123")])
    await session.commit()

    report = await compute_cross_links(session, project="default")
    await session.commit()
    assert report.linked == 1
    assert (await _links(session))[0].confidence == "medium"


async def test_internal_url_host_mapping(session: AsyncSession) -> None:
    now = datetime.now()
    session.add(ServiceRecordRow(
        project="default", group_name="g", name="tap",
        repo_url="r", internal_url="http://tap-svc:8080",
        created_at=now, updated_at=now,
    ))
    await _expose(session, "tap", [_iface("GET", "/ping")])
    # host is the internal_url host, not the service name
    await _outbound(session, "gateway", [_raw_call("tap-svc", "GET", "/ping")])
    await session.commit()

    report = await compute_cross_links(session, project="default")
    await session.commit()
    assert report.linked == 1


# ── negative / isolation ─────────────────────────────────────────────


async def test_unexposed_path_yields_no_link(session: AsyncSession) -> None:
    await _expose(session, "tap", [_iface("GET", "/other")])
    await _outbound(session, "gateway", [_feign_call("tap", "GET", "/missing")])
    await session.commit()

    report = await compute_cross_links(session, project="default")
    await session.commit()
    assert report.linked == 0
    assert await _links(session) == []


async def test_cross_project_isolation(session: AsyncSession) -> None:
    await _expose(session, "tap", [_iface("GET", "/ping")], project="p2")
    await _outbound(session, "gateway", [_feign_call("tap", "GET", "/ping")], project="p1")
    await session.commit()

    # p1 has the outbound call but no matching interface (that's in p2).
    report = await compute_cross_links(session, project="p1")
    await session.commit()
    assert report.linked == 0


async def test_unresolved_target_skipped(session: AsyncSession) -> None:
    await _expose(session, "tap", [_iface("GET", "/ping")])
    await _outbound(session, "gateway", [_raw_call(None, "GET", None)])  # unresolved
    await session.commit()
    report = await compute_cross_links(session, project="default")
    await session.commit()
    assert report.linked == 0


# ── recompute semantics ──────────────────────────────────────────────


async def test_target_scanned_later_is_picked_up(session: AsyncSession) -> None:
    # caller scanned first — target not yet in DB → no edge
    await _outbound(session, "gateway", [_feign_call("tap", "GET", "/ping")])
    await session.commit()
    r1 = await compute_cross_links(session, project="default")
    await session.commit()
    assert r1.linked == 0

    # target scanned later → recompute lights the edge up
    await _expose(session, "tap", [_iface("GET", "/ping")])
    await session.commit()
    r2 = await compute_cross_links(session, project="default")
    await session.commit()
    assert r2.linked == 1


async def test_recompute_is_idempotent(session: AsyncSession) -> None:
    await _expose(session, "tap", [_iface("GET", "/ping")])
    await _outbound(session, "gateway", [_feign_call("tap", "GET", "/ping")])
    await session.commit()

    await compute_cross_links(session, project="default")
    await session.commit()
    await compute_cross_links(session, project="default")
    await session.commit()

    assert len(await _links(session)) == 1  # no duplicate, uq_link_outbound holds


async def test_upsert_outbound_replace_all(session: AsyncSession) -> None:
    await _outbound(session, "gateway", [
        _raw_call("a", "GET", "/1"), _raw_call("b", "GET", "/2"),
    ])
    await session.commit()
    await _outbound(session, "gateway", [_raw_call("a", "GET", "/1")])
    await session.commit()

    from app.db import ServiceOutboundCallRow
    rows = list((await session.scalars(select(ServiceOutboundCallRow))).all())
    assert len(rows) == 1
    assert rows[0].target_path == "/1"


# ── multi-signal resolution (FEAT-031 GAP B) ─────────────────────────


def _feign_call_with_url(host, method, path, raw_url) -> ExtractedOutboundCall:
    return ExtractedOutboundCall(
        kind="feign", target_host=host, target_path=path, http_method=method,
        raw_url=raw_url, resolution="literal", confidence="high",
        file_path="Svc.java", line_number=10,
    )


async def test_url_placeholder_mining_resolves(session: AsyncSession) -> None:
    # feign value 'mdm-list' doesn't match any service, but url placeholder
    # ${service.url.mdm} → 'mdm' does.
    await _expose(session, "mdm", [_iface("POST", "/user/list")])
    await _outbound(session, "audit-investigation", [
        _feign_call_with_url("mdm-list", "POST", "/user/list",
                             "${service.url.mdm:http://localhost:10006/mdm}"),
    ])
    await session.commit()
    report = await compute_cross_links(session, project="default")
    await session.commit()
    assert report.linked == 1


async def test_app_name_alias_resolves(session: AsyncSession) -> None:
    # repo/service name is 'audit-investigation' but its spring app name is
    # 'audit'; a caller referencing ${...audit.service-url} must resolve via
    # the app_name alias.
    now = datetime.now()
    session.add(ServiceRecordRow(
        project="default", group_name="g", name="audit-investigation",
        repo_url="r", app_name="audit", created_at=now, updated_at=now,
    ))
    await _expose(session, "audit-investigation", [_iface("POST", "/decision-logs")])
    await _outbound(session, "parafga", [
        _feign_call_with_url("audit-client", "POST", "/decision-logs",
                             "${parafga.audit.service-url}"),
    ])
    await session.commit()
    report = await compute_cross_links(session, project="default")
    await session.commit()
    assert report.linked == 1
    # edge points at the scan service name, not the app name
    link = (await _links(session))[0]
    iface = await session.get(ServiceInterfaceRow, link.target_interface_id)
    assert iface.service_name == "audit-investigation"


async def test_caller_own_segment_not_self_linked(session: AsyncSession) -> None:
    # ${parafga.audit....} contains 'parafga' (the caller). It must NOT resolve
    # to the caller itself even though parafga exposes the path.
    await _expose(session, "parafga", [_iface("POST", "/decision-logs")])
    await _outbound(session, "parafga", [
        _feign_call_with_url("audit-client", "POST", "/decision-logs",
                             "${parafga.audit.service-url}"),
    ])
    await session.commit()
    report = await compute_cross_links(session, project="default")
    await session.commit()
    assert report.linked == 0  # no audit service exists → no self-loop


# ── version-segment tolerance (real-prod FEAT-031 finding) ───────────


async def test_provider_version_segment_tolerated(session: AsyncSession) -> None:
    # Real case: aam-parent's StsFeignClient declares GET /api/auth/validate,
    # but sts serves GET /api/v1/auth/validate. Link at low confidence.
    await _expose(session, "sts", [_iface("GET", "/api/v1/auth/validate")])
    await _outbound(session, "aam-parent", [
        _feign_call("sts", "GET", "/api/auth/validate"),
    ])
    await session.commit()
    report = await compute_cross_links(session, project="default")
    await session.commit()
    assert report.linked == 1
    assert (await _links(session))[0].confidence == "low"


async def test_caller_version_segment_tolerated(session: AsyncSession) -> None:
    # Symmetric: caller has /v1, provider omits it.
    await _expose(session, "sts", [_iface("GET", "/api/auth/validate")])
    await _outbound(session, "aam-parent", [
        _feign_call("sts", "GET", "/api/v1/auth/validate"),
    ])
    await session.commit()
    report = await compute_cross_links(session, project="default")
    await session.commit()
    assert report.linked == 1
    assert (await _links(session))[0].confidence == "low"


async def test_conflicting_versions_not_linked(session: AsyncSession) -> None:
    # v1 vs v2 are genuinely different APIs — must NOT link.
    await _expose(session, "sts", [_iface("GET", "/api/v2/auth/validate")])
    await _outbound(session, "aam-parent", [
        _feign_call("sts", "GET", "/api/v1/auth/validate"),
    ])
    await session.commit()
    report = await compute_cross_links(session, project="default")
    await session.commit()
    assert report.linked == 0


async def test_exact_match_beats_version_fuzzy(session: AsyncSession) -> None:
    # When the provider exposes the exact path, that wins at high confidence —
    # the version-fuzzy fallback must not downgrade an exact hit.
    await _expose(session, "sts", [_iface("GET", "/api/v1/auth/validate")])
    await _outbound(session, "aam-parent", [
        _feign_call("sts", "GET", "/api/v1/auth/validate"),
    ])
    await session.commit()
    report = await compute_cross_links(session, project="default")
    await session.commit()
    assert report.linked == 1
    assert (await _links(session))[0].confidence == "high"


# ── detect_app_name ──────────────────────────────────────────────────

def test_detect_app_name_yaml_nested(tmp_path) -> None:
    cfg = tmp_path / "audit-web/src/main/resources/application.yml"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("spring:\n  application:\n    name: audit\n", encoding="utf-8")
    assert detect_app_name(tmp_path) == "audit"


def test_detect_app_name_properties(tmp_path) -> None:
    cfg = tmp_path / "web/src/main/resources/application.properties"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("spring.application.name=tap\n", encoding="utf-8")
    assert detect_app_name(tmp_path) == "tap"


def test_detect_app_name_absent(tmp_path) -> None:
    cfg = tmp_path / "web/src/main/resources/application.yml"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("server:\n  port: 8080\n", encoding="utf-8")
    assert detect_app_name(tmp_path) is None


def test_detect_app_name_placeholder_ignored(tmp_path) -> None:
    cfg = tmp_path / "web/src/main/resources/application.yml"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(
        "spring:\n  application:\n    name: ${APP_NAME:}\n", encoding="utf-8"
    )
    assert detect_app_name(tmp_path) is None
