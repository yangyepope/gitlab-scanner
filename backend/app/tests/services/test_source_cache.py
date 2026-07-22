"""Tests for source-cache introspection/eviction + run-data purge (FEAT-012)."""
from __future__ import annotations

from datetime import datetime

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import (
    AIPlanRunRow,
    Base,
    FindingRow,
    InterfaceRiskRunRow,
    ScanRunRow,
    make_sqlite_engine,
)
from app.services.source import cached_shas, evict_cached_sha, repo_cache_hash
from app.services.scan_resume import purge_run_data

REPO = "https://gitlab.test/group/demo.git"


def _mk_cache(cache_dir, sha: str, *, ready: bool = True, files=1) -> None:
    d = cache_dir / "repos" / repo_cache_hash(REPO) / sha / "src"
    d.mkdir(parents=True)
    for i in range(files):
        (d / f"f{i}.txt").write_text("x" * 10)
    if ready:
        (cache_dir / "repos" / repo_cache_hash(REPO) / sha / ".ready").touch()


# ── cached_shas / evict_cached_sha ────────────────────────────────────


def test_cached_shas_lists_ready_and_size(tmp_path) -> None:
    _mk_cache(tmp_path, "sha_aaa", files=3)
    _mk_cache(tmp_path, "sha_bbb", ready=False, files=1)
    out = cached_shas(REPO, cache_dir=tmp_path)
    by = {e["sha"]: e for e in out}
    assert set(by) == {"sha_aaa", "sha_bbb"}
    assert by["sha_aaa"]["ready"] is True and by["sha_bbb"]["ready"] is False
    assert by["sha_aaa"]["size_bytes"] >= 30      # 3 files × 10 bytes
    assert by["sha_aaa"]["pulled_at"] > 0


def test_cached_shas_empty_when_no_bucket(tmp_path) -> None:
    assert cached_shas(REPO, cache_dir=tmp_path) == []


def test_evict_removes_only_that_sha(tmp_path) -> None:
    _mk_cache(tmp_path, "sha_aaa")
    _mk_cache(tmp_path, "sha_bbb")
    assert evict_cached_sha(REPO, "sha_aaa", cache_dir=tmp_path) is True
    remaining = {e["sha"] for e in cached_shas(REPO, cache_dir=tmp_path)}
    assert remaining == {"sha_bbb"}


def test_evict_missing_sha_returns_false(tmp_path) -> None:
    assert evict_cached_sha(REPO, "nope", cache_dir=tmp_path) is False


# ── purge_run_data ────────────────────────────────────────────────────


@pytest.fixture
async def sessions():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


async def test_purge_clears_resume_markers_keeps_findings(sessions) -> None:
    now = datetime.now()
    async with sessions() as s:
        s.add_all([
            ScanRunRow(service_name="svc", sha="s1", started_at=now, status="completed",
                       engines_completed=[], phases_completed={}, resume_count=0),
            AIPlanRunRow(service_name="svc", sha="s1", engine_name="ai_sonnet",
                         interface_id=1, category_name="c", prompt_version="v1",
                         finished_at=now, findings_count=0, outcome="completed"),
            InterfaceRiskRunRow(service_name="svc", sha="s1", interface_id=1,
                                prompt_version="v1", finished_at=now, outcome="completed"),
            # different sha — must be untouched
            AIPlanRunRow(service_name="svc", sha="s2", engine_name="ai_sonnet",
                         interface_id=1, category_name="c", prompt_version="v1",
                         finished_at=now, findings_count=0, outcome="completed"),
            FindingRow(dedup_key="svc-r-F.java-1", service_name="svc", engine="semgrep",
                       rule_id="r", severity="LOW", file_path="F.java", line_number=1,
                       message="m", first_seen_at=now, last_seen_at=now,
                       first_seen_sha="s1", last_seen_sha="s1", status="open"),
        ])
        await s.commit()

    async with sessions() as s:
        counts = await purge_run_data(s, service_name="svc", sha="s1")
        await s.commit()
    assert counts == {"ai_plan_runs": 1, "interface_risk_runs": 1, "scan_runs": 1}

    async with sessions() as s:
        assert (await s.scalars(select(AIPlanRunRow).where(AIPlanRunRow.sha == "s1"))).first() is None
        assert (await s.scalars(select(AIPlanRunRow).where(AIPlanRunRow.sha == "s2"))).first() is not None
        # findings kept
        assert (await s.scalars(select(FindingRow))).first() is not None
