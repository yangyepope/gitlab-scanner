"""Tests for FindingReviewer — post-process AI FP filter (DISC-002).

All tests use a stub AIClient + a fixed call-graph provider — no real LLM
or subprocess. In-memory SQLite via make_sqlite_engine.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import Base, FindingRow, FindingVerdictRow, make_sqlite_engine
from app.db.models import ServiceInterfaceRow
from app.services.engines.ai.client import CompletionResult
from app.services.engines.ai.scope import ReachableMethod
from app.services.findings import FindingInput, FindingReviewer, upsert_finding

SERVICE = "tap"


@pytest_asyncio.fixture
async def sessions():  # type: ignore[misc]
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    yield factory
    await engine.dispose()


# ── stubs ────────────────────────────────────────────────────────────


class _StubClient:
    """Returns a canned JSON verdict for every complete() call."""

    def __init__(self, response_text: str | None = None, failed: bool = False):
        self._text = response_text or ""
        self._failed = failed
        self.calls: list[tuple[str, str]] = []

    def is_configured(self) -> bool:
        return True

    async def complete(self, *, system: str, user: str) -> CompletionResult:
        self.calls.append((system, user))
        if self._failed:
            return CompletionResult(text="", failed=True, failure_reason="stub")
        return CompletionResult(text=self._text)


class _FixedProvider:
    """Returns the same reachable methods for any interface."""

    def __init__(self, methods: list[ReachableMethod] | None = None):
        self._methods = methods or []

    async def reachable_from(self, *, code_root, interface):
        return list(self._methods)


# ── helpers ──────────────────────────────────────────────────────────


async def _insert_finding(
    sessions, *, engine: str = "semgrep", line: int = 42,
    file_path: str = "src/UserController.java",
) -> int:
    async with sessions() as s:
        outcome = await upsert_finding(
            s,
            finding=FindingInput(
                service_name=SERVICE,
                engine=engine,
                rule_id=f"{engine}.rule.x",
                severity="HIGH",
                file_path=file_path,
                line_number=line,
                message="potential issue",
            ),
            sha="sha-1",
        )
        await s.commit()
        return outcome.finding_id


async def _insert_interface(sessions) -> None:
    async with sessions() as s:
        s.add(ServiceInterfaceRow(
            service_name=SERVICE, http_method="GET", path="/api/users",
            handler="com.x.UserController.list",
            file_path="src/UserController.java", line_number=20,
            source="code", extracted_at=datetime.now(),
        ))
        await s.commit()


async def _current_verdict(sessions, finding_id: int) -> FindingVerdictRow | None:
    async with sessions() as s:
        return (await s.scalars(
            select(FindingVerdictRow).where(
                FindingVerdictRow.finding_id == finding_id,
                FindingVerdictRow.is_current.is_(True),
            )
        )).first()


async def _finding(sessions, finding_id: int) -> FindingRow:
    async with sessions() as s:
        return await s.get(FindingRow, finding_id)


def _reviewer(sessions, client, provider=None) -> FindingReviewer:
    return FindingReviewer(
        session_factory=sessions,
        client=client,
        call_graph=provider or _FixedProvider(),
        engines={"semgrep", "codeql", "spotbugs"},
        autoclose_confidence="high",
        concurrency=2,
    )


_FP_HIGH = '{"refuted": true, "reason": "service-layer overwrite l.75", "confidence": "high"}'
_FP_MED = '{"refuted": true, "reason": "maybe cleaned", "confidence": "medium"}'
_TP = '{"refuted": false, "reason": "reachable + no mitigation", "confidence": "high"}'


# ── confidence-tiered effect ─────────────────────────────────────────


async def test_high_confidence_fp_closes_finding(sessions) -> None:
    fid = await _insert_finding(sessions)
    report = await _reviewer(sessions, _StubClient(_FP_HIGH)).review(
        service_name=SERVICE, code_root=Path("/nonexistent"), review_override=True,
    )
    assert report.reviewed == 1 and report.false_positive == 1 and report.closed == 1

    v = await _current_verdict(sessions, fid)
    assert v is not None
    assert v.verdict == "false_positive" and v.confidence == "high"
    assert v.layer == "post_process"

    row = await _finding(sessions, fid)
    assert row.status == "closed"
    # Distinct reason so it stays OUT of the human-FP feedback loop.
    assert row.closed_reason == "ai_false_positive"


async def test_medium_confidence_fp_keeps_open(sessions) -> None:
    fid = await _insert_finding(sessions)
    report = await _reviewer(sessions, _StubClient(_FP_MED)).review(
        service_name=SERVICE, code_root=Path("/nonexistent"), review_override=True,
    )
    assert report.false_positive == 1 and report.closed == 0

    v = await _current_verdict(sessions, fid)
    assert v.verdict == "false_positive" and v.confidence == "medium"
    row = await _finding(sessions, fid)
    assert row.status == "open"          # kept — only downweighted
    assert row.closed_reason is None


async def test_true_positive_keeps_open(sessions) -> None:
    fid = await _insert_finding(sessions)
    report = await _reviewer(sessions, _StubClient(_TP)).review(
        service_name=SERVICE, code_root=Path("/nonexistent"), review_override=True,
    )
    assert report.true_positive == 1 and report.closed == 0
    v = await _current_verdict(sessions, fid)
    assert v.verdict == "true_positive"
    assert (await _finding(sessions, fid)).status == "open"


# ── scope filtering ──────────────────────────────────────────────────


async def test_cve_and_secret_engines_not_reviewed(sessions) -> None:
    trivy = await _insert_finding(sessions, engine="trivy")
    secret = await _insert_finding(sessions, engine="trufflehog")
    client = _StubClient(_FP_HIGH)
    report = await _reviewer(sessions, client).review(
        service_name=SERVICE, code_root=Path("/nonexistent"), review_override=True,
    )
    # Neither engine is in the configured SAST set → nothing reviewed.
    assert report.reviewed == 0
    assert not client.calls
    assert await _current_verdict(sessions, trivy) is None
    assert await _current_verdict(sessions, secret) is None


# ── failure isolation ────────────────────────────────────────────────


async def test_ai_error_marks_needs_review_not_silent(sessions) -> None:
    # An inconclusive review (LLM error) must NOT be a silent skip: it writes
    # a `needs_review` marker (distinguishable from never-reviewed) and leaves
    # the finding OPEN so it's re-judged next scan.
    fid = await _insert_finding(sessions)
    report = await _reviewer(sessions, _StubClient(failed=True)).review(
        service_name=SERVICE, code_root=Path("/nonexistent"), review_override=True,
    )
    assert report.reviewed == 1 and report.skipped_error == 1
    assert (await _current_verdict(sessions, fid)).verdict == "needs_review"
    assert (await _finding(sessions, fid)).status == "open"   # never auto-closed


async def test_unparseable_output_marks_needs_review(sessions) -> None:
    fid = await _insert_finding(sessions)
    report = await _reviewer(sessions, _StubClient("not json")).review(
        service_name=SERVICE, code_root=Path("/nonexistent"), review_override=True,
    )
    assert report.skipped_error == 1
    assert (await _current_verdict(sessions, fid)).verdict == "needs_review"
    assert (await _finding(sessions, fid)).status == "open"


# ── enable / override ────────────────────────────────────────────────


async def test_disabled_override_is_noop(sessions) -> None:
    fid = await _insert_finding(sessions)
    client = _StubClient(_FP_HIGH)
    report = await _reviewer(sessions, client).review(
        service_name=SERVICE, code_root=Path("/nonexistent"), review_override=False,
    )
    assert report.enabled is False
    assert not client.calls                                   # never called LLM
    assert await _current_verdict(sessions, fid) is None


async def test_override_none_falls_back_to_global_default_on(sessions) -> None:
    # Global AI_FINDING_REVIEW_ENABLED now defaults to True (FEAT: review on),
    # so override=None → review RUNS and writes a verdict.
    fid = await _insert_finding(sessions)
    report = await _reviewer(sessions, _StubClient(_FP_HIGH)).review(
        service_name=SERVICE, code_root=Path("/nonexistent"), review_override=None,
    )
    assert report.enabled is True
    assert (await _current_verdict(sessions, fid)).verdict == "false_positive"


# ── reachability signal ──────────────────────────────────────────────


async def test_unreachable_finding_adds_reachability_hint(sessions) -> None:
    # No interfaces / empty reach index → finding is not reachable → the
    # refutation prompt gets the REACHABILITY NOTE.
    await _insert_finding(sessions)
    client = _StubClient(_TP)
    await _reviewer(sessions, client).review(
        service_name=SERVICE, code_root=Path("/nonexistent"), review_override=True,
    )
    assert client.calls
    _, user_prompt = client.calls[0]
    assert "REACHABILITY NOTE" in user_prompt


async def test_reachable_finding_has_no_hint(sessions) -> None:
    await _insert_finding(sessions, line=42)
    await _insert_interface(sessions)
    # Provider marks the finding's file lines 1-100 reachable → line 42 is in.
    provider = _FixedProvider([ReachableMethod(
        fqn="com.x.UserController.list",
        file_path="src/UserController.java", start_line=1, end_line=100,
    )])
    client = _StubClient(_TP)
    await _reviewer(sessions, client, provider).review(
        service_name=SERVICE, code_root=Path("/nonexistent"), review_override=True,
    )
    _, user_prompt = client.calls[0]
    assert "REACHABILITY NOTE" not in user_prompt
