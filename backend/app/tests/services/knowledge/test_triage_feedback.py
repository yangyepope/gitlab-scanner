"""Tests for triage feedback loop (task #177).

Two layers under test:
  1. `close_finding` accepts the new `fp` reason.
  2. `_fetch_historical_fp_bullets` reads them back into the AI prompt.
"""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import Base, FindingRow, make_sqlite_engine
from app.services.findings.writer import close_finding, reopen_finding
from app.services.knowledge.context import _fetch_historical_fp_bullets


@pytest.fixture
async def sessions():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


async def _insert_finding(
    sessions, *,
    finding_id: int | None = None,
    service: str = "svc-a",
    rule_id: str = "ai/owasp_api01_bola/tenant-id-from-body",
    file_path: str = "src/main/java/X.java",
    line: int = 25,
    message: str = "tenantId from body without ownership check",
    severity: str = "HIGH",
):
    async with sessions() as s:
        now = datetime.now()
        row = FindingRow(
            dedup_key=f"{service}-{rule_id}-{file_path}-{line}",
            service_name=service,
            engine="ai_sonnet",
            rule_id=rule_id,
            severity=severity,
            file_path=file_path,
            line_number=line,
            message=message,
            first_seen_at=now,
            last_seen_at=now,
            first_seen_sha="abc",
            last_seen_sha="abc",
            status="open",
        )
        s.add(row)
        await s.commit()
        return row.id


# ── close_finding accepts 'fp' ────────────────────────────────────────


async def test_close_with_fp_reason(sessions) -> None:
    fid = await _insert_finding(sessions)
    async with sessions() as s:
        await close_finding(
            s, finding_id=fid, reason="fp", by="alice",
            note="single-admin model — BOLA inapplicable",
        )
        await s.commit()
        row = (await s.scalars(
            select(FindingRow).where(FindingRow.id == fid)
        )).first()
    assert row.status == "closed"
    assert row.closed_reason == "fp"
    assert row.closed_by == "alice"
    assert "single-admin" in row.closed_note


async def test_reopen_clears_fp_mark(sessions) -> None:
    fid = await _insert_finding(sessions)
    async with sessions() as s:
        await close_finding(s, finding_id=fid, reason="fp", by="alice")
        await s.commit()
        await reopen_finding(s, finding_id=fid)
        await s.commit()
        row = (await s.scalars(
            select(FindingRow).where(FindingRow.id == fid)
        )).first()
    assert row.status == "open"
    assert row.closed_reason is None
    assert row.closed_at is None


# ── _fetch_historical_fp_bullets ──────────────────────────────────────


async def test_fp_bullets_empty_when_no_fp_findings(sessions) -> None:
    await _insert_finding(sessions)  # open
    async with sessions() as s:
        bullets = await _fetch_historical_fp_bullets(s, "svc-a")
    assert bullets == []


async def test_fp_bullets_only_fp_not_other_closed_reasons(sessions) -> None:
    """`fixed` / `wontfix` / `suppressed` close reasons must NOT appear."""
    f1 = await _insert_finding(sessions, file_path="A.java", line=10)
    f2 = await _insert_finding(sessions, file_path="B.java", line=20)
    f3 = await _insert_finding(sessions, file_path="C.java", line=30)
    async with sessions() as s:
        await close_finding(s, finding_id=f1, reason="fp", by="alice")
        await close_finding(s, finding_id=f2, reason="wontfix", by="alice")
        await close_finding(s, finding_id=f3, reason="fixed", by="alice")
        await s.commit()
        bullets = await _fetch_historical_fp_bullets(s, "svc-a")
    assert len(bullets) == 1
    assert "A.java:10" in bullets[0]


async def test_fp_bullets_isolated_per_service(sessions) -> None:
    f1 = await _insert_finding(sessions, service="svc-a")
    f2 = await _insert_finding(
        sessions, service="svc-b", file_path="other.java", line=99,
    )
    async with sessions() as s:
        await close_finding(s, finding_id=f1, reason="fp", by="x")
        await close_finding(s, finding_id=f2, reason="fp", by="x")
        await s.commit()
        bullets_a = await _fetch_historical_fp_bullets(s, "svc-a")
        bullets_b = await _fetch_historical_fp_bullets(s, "svc-b")
    assert len(bullets_a) == 1 and len(bullets_b) == 1
    assert "other.java" not in bullets_a[0]
    assert "other.java" in bullets_b[0]


async def test_fp_bullets_use_close_note_when_present(sessions) -> None:
    """Operator's closed_note is the most useful — explain WHY this is FP."""
    fid = await _insert_finding(
        sessions, message="tenantId from body without ownership check",
    )
    async with sessions() as s:
        await close_finding(
            s, finding_id=fid, reason="fp", by="alice",
            note="single-admin: there is no other user",
        )
        await s.commit()
        bullets = await _fetch_historical_fp_bullets(s, "svc-a")
    assert "single-admin" in bullets[0]
    # The original finding message is replaced when there's a note
    assert "ownership check" not in bullets[0]


async def test_fp_bullets_fallback_to_message_when_no_note(sessions) -> None:
    fid = await _insert_finding(
        sessions, message="tenantId from body without ownership check",
    )
    async with sessions() as s:
        await close_finding(
            s, finding_id=fid, reason="fp", by="alice", note=None,
        )
        await s.commit()
        bullets = await _fetch_historical_fp_bullets(s, "svc-a")
    assert "ownership check" in bullets[0]


async def test_fp_bullets_capped_and_recency_ordered(sessions) -> None:
    """Newest-closed FP first; cap at max_items."""
    base = datetime.now()
    ids: list[int] = []
    for i in range(20):
        ids.append(await _insert_finding(
            sessions, file_path=f"F{i:02d}.java", line=i,
        ))
    async with sessions() as s:
        for i, fid in enumerate(ids):
            # ascending close times → last one (i=19) is newest
            await close_finding(
                s, finding_id=fid, reason="fp", by="x",
                now=base + timedelta(minutes=i),
            )
        await s.commit()
        bullets = await _fetch_historical_fp_bullets(s, "svc-a", max_items=5)
    assert len(bullets) == 5
    # Most recent (F19) should be first
    assert "F19.java:19" in bullets[0]
    assert "F00.java" not in " ".join(bullets)


async def test_fp_bullets_format_includes_rule_id_and_location(sessions) -> None:
    fid = await _insert_finding(
        sessions,
        rule_id="ai/owasp_api01_bola/no-ownership",
        file_path="path/to/TenantController.java",
        line=42,
    )
    async with sessions() as s:
        await close_finding(s, finding_id=fid, reason="fp", by="alice",
                            note="single-admin")
        await s.commit()
        bullets = await _fetch_historical_fp_bullets(s, "svc-a")
    # Must contain rule_id + filename basename + line
    assert "ai/owasp_api01_bola/no-ownership" in bullets[0]
    assert "TenantController.java:42" in bullets[0]


async def test_fp_bullets_long_note_truncated(sessions) -> None:
    fid = await _insert_finding(sessions)
    long_note = "x" * 1000
    async with sessions() as s:
        await close_finding(s, finding_id=fid, reason="fp", by="x",
                            note=long_note)
        await s.commit()
        bullets = await _fetch_historical_fp_bullets(
            s, "svc-a", max_chars_each=200,
        )
    assert len(bullets[0]) < 350   # rule_id + loc + 200-char note + glue
    assert bullets[0].endswith("...")


# ── DeploymentContext rendering picks up the bullets ─────────────────


async def test_deployment_context_includes_historical_fps_in_block(sessions) -> None:
    """End-to-end: a FP-marked finding shows up in the HARD CONSTRAINTS
    block under `Confirmed past false positives`."""
    from app.services.knowledge.deployment_context import DeploymentContext

    fid = await _insert_finding(
        sessions,
        rule_id="ai/owasp_api01_bola/tenant-from-body",
        file_path="X.java",
        line=10,
    )
    async with sessions() as s:
        await close_finding(s, finding_id=fid, reason="fp", by="alice",
                            note="single-admin — BOLA inapplicable")
        await s.commit()
        bullets = await _fetch_historical_fp_bullets(s, "svc-a")
    # Inject manually (this is what build_ai_context does)
    ctx = DeploymentContext()
    ctx.known_fps = bullets
    block = ctx.to_prompt_block()
    assert "Confirmed past false positives" in block
    assert "single-admin" in block
    assert "ai/owasp_api01_bola/tenant-from-body" in block
