"""Tests for cross-engine corroboration — ADR-0016."""
from __future__ import annotations

from datetime import datetime

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import Base, make_sqlite_engine
from app.db.models import FindingGroupRow, FindingRow
from app.services.findings import FindingInput, corroborate, upsert_finding


@pytest_asyncio.fixture
async def session() -> AsyncSession:  # type: ignore[misc]
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as s:
        yield s
    await engine.dispose()


def _finding(
    engine: str,
    *,
    rule_id: str = "r1",
    file_path: str = "src/U.java",
    line_number: int = 42,
    cwe_id: str | None = "CWE-89",
    service_name: str = "demo",
) -> FindingInput:
    return FindingInput(
        service_name=service_name,
        engine=engine,
        rule_id=rule_id,
        severity="HIGH",
        file_path=file_path,
        line_number=line_number,
        cwe_id=cwe_id,
    )


async def _seed(session, *findings: FindingInput) -> list[int]:
    ids = []
    for f in findings:
        outcome = await upsert_finding(session, finding=f, sha="aaa")
        ids.append(outcome.finding_id)
    await session.commit()
    return ids


async def _groups(session, service_name: str = "demo"):
    return (await session.execute(
        select(FindingGroupRow).where(FindingGroupRow.service_name == service_name)
    )).scalars().all()


# ── single-engine baseline ──────────────────────────────────────────


async def test_single_engine_produces_low_confidence_singleton(session) -> None:
    await _seed(session, _finding("semgrep"))
    report = await corroborate(session, service_name="demo")
    await session.commit()

    groups = await _groups(session)
    assert len(groups) == 1
    assert groups[0].confidence == "LOW"
    assert groups[0].cross_type is False
    assert groups[0].member_count == 1
    assert report.high_confidence_groups == 0
    assert report.findings_seen == 1


# ── cross-type join (AI + tool) ─────────────────────────────────────


async def test_ai_and_tool_engine_join_to_high_confidence(session) -> None:
    await _seed(
        session,
        _finding("semgrep", rule_id="sql-injection"),
        _finding("ai_sonnet", rule_id="sql-via-jdbc"),
    )
    await corroborate(session, service_name="demo")
    await session.commit()

    [g] = await _groups(session)
    assert g.confidence == "HIGH"
    assert g.cross_type is True
    assert g.member_count == 2
    engines = g.evidence["engines"]
    assert sorted(engines) == ["ai_sonnet", "semgrep"]


# ── 2 tools, no AI ─────────────────────────────────────────────────


async def test_two_tool_engines_join_to_high_not_cross_type(session) -> None:
    await _seed(
        session,
        _finding("semgrep", rule_id="sql-injection"),
        _finding("codeql", rule_id="java/sql-injection"),
    )
    await corroborate(session, service_name="demo")
    await session.commit()

    [g] = await _groups(session)
    assert g.confidence == "HIGH"
    assert g.cross_type is False   # both engines are tool-kind


# ── AI dual pass ────────────────────────────────────────────────────


async def test_ai_dual_pass_joins_to_medium(session) -> None:
    await _seed(
        session,
        _finding("ai_sonnet", rule_id="sql-via-jdbc"),
        _finding("ai_opus", rule_id="sql-injection"),
    )
    await corroborate(session, service_name="demo")
    await session.commit()

    [g] = await _groups(session)
    assert g.confidence == "MEDIUM"
    assert g.cross_type is False


# ── line ± 5 boundary ───────────────────────────────────────────────


async def test_line_within_window_joins(session) -> None:
    await _seed(
        session,
        _finding("semgrep", line_number=42),
        _finding("codeql", line_number=47),   # +5 exactly → still joins
    )
    await corroborate(session, service_name="demo")
    await session.commit()

    [g] = await _groups(session)
    assert g.member_count == 2


async def test_line_beyond_window_does_not_join(session) -> None:
    await _seed(
        session,
        _finding("semgrep", line_number=10),
        _finding("codeql", line_number=80),   # 70 lines apart → separate
    )
    await corroborate(session, service_name="demo")
    await session.commit()

    groups = await _groups(session)
    assert len(groups) == 2
    for g in groups:
        assert g.confidence == "LOW"
        assert g.member_count == 1


async def test_line_across_bucket_boundary_still_joins(session) -> None:
    """Bucket boundary (line 5/6 with bucket size 6) should NOT split a
    real ±5 pair — the corroborator bridges bucket boundaries."""
    await _seed(
        session,
        _finding("semgrep", line_number=5),
        _finding("codeql", line_number=10),    # 5 apart, crosses bucket
    )
    await corroborate(session, service_name="demo")
    await session.commit()

    [g] = await _groups(session)
    assert g.member_count == 2


# ── CWE constraint ─────────────────────────────────────────────────


async def test_different_cwes_at_same_location_dont_join(session) -> None:
    await _seed(
        session,
        _finding("semgrep", line_number=42, cwe_id="CWE-89"),
        _finding("codeql", line_number=42, cwe_id="CWE-79"),
    )
    await corroborate(session, service_name="demo")
    await session.commit()

    groups = await _groups(session)
    assert len(groups) == 2   # different CWEs → never joined


async def test_findings_without_cwe_become_singletons(session) -> None:
    await _seed(
        session,
        _finding("semgrep", cwe_id=None),
        _finding("codeql", cwe_id=None),   # same file/line/no-cwe
    )
    await corroborate(session, service_name="demo")
    await session.commit()

    groups = await _groups(session)
    # No-CWE findings NEVER auto-join even at same file/line.
    assert len(groups) == 2
    for g in groups:
        assert g.member_count == 1
        assert g.confidence == "LOW"


# ── findings.finding_group_id back-fill ────────────────────────────


async def test_finding_group_id_is_filled(session) -> None:
    ids = await _seed(
        session,
        _finding("semgrep"),
        _finding("ai_sonnet"),
    )
    await corroborate(session, service_name="demo")
    await session.commit()

    rows = (await session.execute(
        select(FindingRow).where(FindingRow.id.in_(ids))
    )).scalars().all()
    group_ids = {r.finding_group_id for r in rows}
    # Both findings point to the SAME group
    assert len(group_ids) == 1
    assert None not in group_ids


# ── idempotency ─────────────────────────────────────────────────────


async def test_corroborate_is_idempotent(session) -> None:
    await _seed(
        session,
        _finding("semgrep"),
        _finding("ai_sonnet"),
    )
    r1 = await corroborate(session, service_name="demo")
    await session.commit()
    g1 = await _groups(session)

    r2 = await corroborate(session, service_name="demo")
    await session.commit()
    g2 = await _groups(session)

    # Re-run produces the same shape (one group, same confidence).
    assert r1.groups_created == r2.groups_created == 1
    assert len(g1) == len(g2) == 1
    assert g1[0].confidence == g2[0].confidence
    assert sorted(g1[0].evidence["engines"]) == sorted(g2[0].evidence["engines"])


# ── service isolation ──────────────────────────────────────────────


async def test_other_services_not_affected(session) -> None:
    await _seed(
        session,
        _finding("semgrep", service_name="A"),
        _finding("ai_sonnet", service_name="A"),
        _finding("semgrep", service_name="B"),
    )
    await corroborate(session, service_name="A")
    await session.commit()

    groups_a = await _groups(session, "A")
    groups_b = await _groups(session, "B")
    assert len(groups_a) == 1
    # Service B's finding wasn't touched (it's not in A's join scope).
    assert len(groups_b) == 0


async def test_padded_and_unpadded_cwe_join_after_normalization(session) -> None:
    """FIX-002 regression: codeql `CWE-022` + ai `CWE-22` on the same
    file/line must land in one cross_type group once writes go through
    upsert_finding's normalization."""
    from app.services.findings import FindingInput, corroborate, upsert_finding

    for engine, cwe in (("codeql", "CWE-022"), ("ai_sonnet", "CWE-22")):
        await upsert_finding(session, finding=FindingInput(
            service_name="svc", engine=engine, rule_id=f"{engine}.r",
            severity="HIGH", file_path="src/A.java", line_number=10,
            message="x", cwe_id=cwe,
        ), sha="s")
    await session.commit()

    report = await corroborate(session, service_name="svc")
    await session.commit()
    assert report.cross_type_groups == 1
    assert report.high_confidence_groups == 1
