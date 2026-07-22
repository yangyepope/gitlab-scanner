"""Tests for AIEngine — uses a stub LLM client to exercise the full loop
without hitting the network or requiring an API key.
"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime
from pathlib import Path
from textwrap import dedent

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import (
    Base,
    ServiceInterfaceRow,
    ServiceKnowledgeDocRow,
    make_sqlite_engine,
)
from app.services.engines import AIEngine, CompletionResult, HuntCategory
from app.services.engines.ai import OWASP_API01_BOLA


@pytest_asyncio.fixture
async def session_factory():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    yield factory
    await engine.dispose()


def _populate_service(factory_async_sessionmaker, code_root: Path):
    """Helper: create a controller file on disk + interface row in DB."""
    code = dedent("""
        package com.x;
        @RestController
        @RequestMapping("/api/orders")
        public class OrderController {
            @PostMapping("/{id}/cancel")
            public void cancel(@PathVariable Long id) {
                // BUG: no ownership check — any user can cancel any order
                orderRepo.cancel(id);
            }
        }
    """).lstrip()
    file_path = code_root / "OrderController.java"
    file_path.write_text(code, encoding="utf-8")
    return file_path, code


async def _insert_interface(session, **overrides):
    defaults = dict(
        service_name="demo",
        http_method="POST",
        path="/api/orders/{id}/cancel",
        handler="com.x.OrderController.cancel",
        file_path="OrderController.java",
        line_number=5,
        source="code",
        extracted_at=datetime.now(),
        source_sha="sha-1",
    )
    defaults.update(overrides)
    row = ServiceInterfaceRow(**defaults)
    session.add(row)
    return row


# ── Stub client ──────────────────────────────────────────────────────


class _StubClient:
    """Returns a pre-baked response. Records all calls."""

    def __init__(
        self,
        response_text: str = '{"findings": []}',
        *,
        failed: bool = False,
        configured: bool = True,
    ):
        self.response_text = response_text
        self.failed = failed
        self._configured = configured
        self.calls: list[dict] = []

    def is_configured(self) -> bool:
        return self._configured

    async def complete(self, *, system: str, user: str, model: str | None = None) -> CompletionResult:
        self.calls.append({"system": system, "user": user, "model": model})
        return CompletionResult(
            text=self.response_text,
            failed=self.failed,
            failure_reason="stub failure" if self.failed else None,
        )


# ── Tests ────────────────────────────────────────────────────────────


async def test_scan_returns_findings_from_llm(
    tmp_path: Path, session_factory,
) -> None:
    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session)
        await session.commit()

    client = _StubClient(response_text=json.dumps({
        "findings": [
            {
                "rule_id": "ai/authz_bypass/no_ownership_check",
                "severity": "HIGH",
                "line_number": 7,
                "message": "Cancel endpoint accepts order id but doesn't check ownership",
                "cwe_id": "CWE-639",
            }
        ]
    }))

    engine = AIEngine(client=client, session_factory=session_factory, categories=[OWASP_API01_BOLA])
    result = await engine.scan(tmp_path, service_name="demo")

    assert result.status == "ok"
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.engine == "ai_agentskills"
    assert f.rule_id == "ai/authz_bypass/no_ownership_check"
    assert f.severity == "HIGH"
    assert f.line_number == 7
    assert f.cwe_id == "CWE-639"
    assert f.file_path == "OrderController.java"
    assert f.raw_output is not None
    assert f.raw_output["category"] == "owasp_api01_bola"

    # Stub was called once per (category × file) = 1 × 1
    assert len(client.calls) == 1


async def test_scan_empty_findings_returns_ok(
    tmp_path: Path, session_factory,
) -> None:
    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session)
        await session.commit()

    client = _StubClient(response_text='{"findings": []}')
    engine = AIEngine(client=client, session_factory=session_factory, categories=[OWASP_API01_BOLA])
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "ok"
    assert result.findings == []


async def test_checkpoint_persists_verdict_attribution_and_run_id(
    tmp_path: Path, session_factory, monkeypatch,
) -> None:
    """FIX-011 tripwire — the per-plan checkpoint must persist the finding
    row, its scan verdict, interface attribution AND scan_run_id atomically.

    Regression guard for BUG-003's recurrence: these used to be written only
    later by RealScanner._run_engine, so a run that died (or a resume that
    skipped a 'completed' plan) between the checkpoint and that step left the
    finding permanently without a verdict / attribution / run_id.
    """
    from sqlalchemy import select

    from app.db.models import (
        FindingInterfaceLinkRow,
        FindingRow,
        FindingVerdictRow,
        ScanRunRow,
    )

    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        iface = await _insert_interface(session)
        run = ScanRunRow(
            service_name="demo", sha="sha-1", started_at=datetime.now(),
        )
        session.add(run)
        await session.commit()
        iface_id = iface.id
        run_id = run.id

    # A findings-JSON response doubles as a non-refuting verifier response
    # (no "refuted" key → refuted=False), so the finding survives with a
    # scan_verdict attached — exactly the state the checkpoint must persist.
    client = _StubClient(response_text=json.dumps({
        "findings": [{
            "rule_id": "ai/authz_bypass/no_ownership_check",
            "severity": "HIGH",
            "line_number": 7,
            "message": "no ownership check",
            "cwe_id": "CWE-639",
        }]
    }))
    from app.core.config import settings
    monkeypatch.setattr(settings, "AI_ENGINE_VERIFY", True)  # verify → scan_verdict set
    engine = AIEngine(
        client=client, session_factory=session_factory,
        categories=[OWASP_API01_BOLA],
    )

    result = await engine.scan(
        tmp_path, service_name="demo", sha="sha-1", run_id=run_id,
    )
    # Engine self-persisted → RealScanner must skip its own re-persist.
    assert result.persisted is True

    async with session_factory() as session:
        f = (await session.scalars(select(FindingRow))).one()
        assert f.last_seen_scan_run_id == run_id
        assert f.interface_id == iface_id

        verdicts = (await session.scalars(
            select(FindingVerdictRow).where(
                FindingVerdictRow.finding_id == f.id,
            )
        )).all()
        current = [v for v in verdicts if v.is_current]
        assert len(current) == 1
        assert current[0].layer == "scan"
        assert current[0].verdict == "true_positive"

        links = (await session.scalars(
            select(FindingInterfaceLinkRow).where(
                FindingInterfaceLinkRow.finding_id == f.id,
            )
        )).all()
        assert len(links) == 1
        assert links[0].interface_id == iface_id
        assert links[0].via == "direct_handler"


async def test_scan_no_controller_files_returns_ok_zero(
    tmp_path: Path, session_factory,
) -> None:
    """Service has no interfaces → nothing to scan, no LLM calls."""
    client = _StubClient()
    engine = AIEngine(client=client, session_factory=session_factory, categories=[OWASP_API01_BOLA])
    result = await engine.scan(tmp_path, service_name="ghost")
    assert result.status == "ok"
    assert result.findings == []
    assert client.calls == []   # no calls made


async def test_selective_verify_by_severity(
    tmp_path: Path, session_factory, monkeypatch,
) -> None:
    """FEAT-023: with verify on but AI_ENGINE_VERIFY_SEVERITIES='CRITICAL',
    only CRITICAL findings get a scan_verdict; lower severities are kept
    without the refutation pass."""
    from app.core.config import settings

    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session)
        await session.commit()

    client = _StubClient(response_text=json.dumps({
        "findings": [
            {"rule_id": "ai/x/crit", "severity": "CRITICAL", "line_number": 7,
             "message": "crit", "cwe_id": "CWE-89"},
            {"rule_id": "ai/x/med", "severity": "MEDIUM", "line_number": 8,
             "message": "med", "cwe_id": "CWE-79"},
        ]
    }))
    monkeypatch.setattr(settings, "AI_ENGINE_VERIFY_SEVERITIES", "CRITICAL")
    monkeypatch.setattr(settings, "AI_ENGINE_VERIFY", True)
    engine = AIEngine(
        client=client, session_factory=session_factory,
        categories=[OWASP_API01_BOLA],
    )

    result = await engine.scan(tmp_path, service_name="demo")
    by_sev = {f.severity: f for f in result.findings}
    assert set(by_sev) == {"CRITICAL", "MEDIUM"}          # both kept
    assert by_sev["CRITICAL"].scan_verdict is not None    # verified
    assert by_sev["MEDIUM"].scan_verdict is None          # skipped by policy


async def test_per_project_config_override_wins(
    tmp_path: Path, session_factory, monkeypatch,
) -> None:
    """FEAT-027 M3: a project_config row overrides the global verify setting
    for that project only. Global verify ON, but project 'pB' overrode it OFF
    → its findings get no scan_verdict; a project with no override stays ON."""
    from datetime import datetime

    from app.core.config import settings
    from app.db.models import ProjectConfigRow

    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session, project="pB")
        await _insert_interface(session, project="pA")
        session.add(ProjectConfigRow(
            project="pB", key="AI_ENGINE_VERIFY", value=False,
            updated_at=datetime.now(),
        ))
        await session.commit()

    def _mk_client():
        return _StubClient(response_text=json.dumps({
            "findings": [{
                "rule_id": "ai/x/crit", "severity": "CRITICAL", "line_number": 7,
                "message": "crit", "cwe_id": "CWE-89",
            }]
        }))

    monkeypatch.setattr(settings, "AI_ENGINE_VERIFY", True)  # global ON

    # Project pB overrode verify OFF → no verdict.
    engine = AIEngine(
        client=_mk_client(), session_factory=session_factory,
        categories=[OWASP_API01_BOLA],
    )
    rb = await engine.scan(tmp_path, service_name="demo", project="pB")
    assert rb.findings and rb.findings[0].scan_verdict is None

    # Project pA has no override → global ON → verdict present.
    engine2 = AIEngine(
        client=_mk_client(), session_factory=session_factory,
        categories=[OWASP_API01_BOLA],
    )
    ra = await engine2.scan(tmp_path, service_name="demo", project="pA")
    assert ra.findings and ra.findings[0].scan_verdict is not None


async def test_scan_file_missing_on_disk_skipped(
    tmp_path: Path, session_factory,
) -> None:
    """File in DB but not on disk → engine skips it gracefully."""
    async with session_factory() as session:
        await _insert_interface(session, file_path="GoneController.java")
        await session.commit()

    client = _StubClient()
    engine = AIEngine(client=client, session_factory=session_factory, categories=[OWASP_API01_BOLA])
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "ok"
    assert result.findings == []
    assert client.calls == []


async def test_llm_failure_per_file_does_not_abort_engine(
    tmp_path: Path, session_factory,
) -> None:
    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session)
        await session.commit()

    client = _StubClient(failed=True)
    engine = AIEngine(client=client, session_factory=session_factory, categories=[OWASP_API01_BOLA])
    result = await engine.scan(tmp_path, service_name="demo")
    # Per-file failure → just that file's findings empty; engine status still ok
    assert result.status == "ok"
    assert result.findings == []


async def test_llm_returns_malformed_json_dropped(
    tmp_path: Path, session_factory,
) -> None:
    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session)
        await session.commit()

    client = _StubClient(response_text="I think there's a bug at line 7")
    engine = AIEngine(client=client, session_factory=session_factory, categories=[OWASP_API01_BOLA])
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "ok"
    assert result.findings == []


async def test_llm_returns_invalid_severity_normalized(
    tmp_path: Path, session_factory,
) -> None:
    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session)
        await session.commit()

    client = _StubClient(response_text=json.dumps({
        "findings": [{
            "rule_id": "ai/authz_bypass/x",
            "severity": "EXTREME",   # not a valid severity
            "line_number": 5,
            "message": "x",
        }]
    }))
    engine = AIEngine(client=client, session_factory=session_factory, categories=[OWASP_API01_BOLA])
    result = await engine.scan(tmp_path, service_name="demo")
    [f] = result.findings
    assert f.severity == "MEDIUM"   # normalized fallback


async def test_llm_response_with_code_fences_still_parsed(
    tmp_path: Path, session_factory,
) -> None:
    """LLM sometimes wraps JSON in ```json fences even when told not to."""
    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session)
        await session.commit()

    client = _StubClient(response_text=
        '```json\n{"findings": [{"rule_id": "ai/authz_bypass/x", "severity": "HIGH", '
        '"line_number": 5, "message": "x", "cwe_id": "CWE-285"}]}\n```'
    )
    engine = AIEngine(client=client, session_factory=session_factory, categories=[OWASP_API01_BOLA])
    result = await engine.scan(tmp_path, service_name="demo")
    assert len(result.findings) == 1


async def test_service_context_passed_in_prompt(
    tmp_path: Path, session_factory,
) -> None:
    """CLAUDE.md content should reach the LLM."""
    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session)
        session.add(ServiceKnowledgeDocRow(
            service_name="demo",
            sha="sha-1",
            doc_path="CLAUDE.md",
            content="# demo\nThis service requires tenant_id on every query.",
            content_hash="hash",
            source="convention",
            created_at=datetime.now(),
        ))
        await session.commit()

    client = _StubClient()
    engine = AIEngine(client=client, session_factory=session_factory, categories=[OWASP_API01_BOLA])
    await engine.scan(tmp_path, service_name="demo")

    [call] = client.calls
    assert "tenant_id" in call["user"]   # CLAUDE.md content reached the prompt
    assert "OrderController.java" in call["user"]
    assert "authz" in call["system"].lower()


async def test_multiple_categories_multiple_calls(
    tmp_path: Path, session_factory,
) -> None:
    """Number of LLM calls = categories × files."""
    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session)
        await session.commit()

    cat1 = HuntCategory(
        name="cat1",
        system_prompt="sys1",
        user_prompt_template="{service_context}\n{file_path}\n{code}",
    )
    cat2 = HuntCategory(
        name="cat2",
        system_prompt="sys2",
        user_prompt_template="{service_context}\n{file_path}\n{code}",
    )
    client = _StubClient()
    engine = AIEngine(
        client=client,
        session_factory=session_factory,
        categories=[cat1, cat2],
    )
    await engine.scan(tmp_path, service_name="demo")
    assert len(client.calls) == 2     # 2 categories × 1 file


async def test_no_categories_zero_work(
    tmp_path: Path, session_factory,
) -> None:
    client = _StubClient()
    engine = AIEngine(
        client=client,
        session_factory=session_factory,
        categories=[],
    )
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "ok"
    assert client.calls == []


async def test_skipped_when_client_not_configured(
    tmp_path: Path, session_factory,
) -> None:
    """If the LLM client lacks credentials (e.g. no ANTHROPIC_API_KEY),
    the engine must short-circuit at the top of scan() — NOT iterate
    100s of interfaces × 12 categories of plans only to fail every one
    of them at the bottom of the stack (the original bug found by the
    first real-world scan).
    """
    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session, file_path="OrderController.java")

    client = _StubClient(configured=False)
    engine = AIEngine(
        client=client,
        session_factory=session_factory,
    )
    result = await engine.scan(tmp_path, service_name="demo")
    assert result.status == "skipped"
    assert "not configured" in result.message
    # Critically: NO plan iteration, NO LLM calls attempted.
    assert client.calls == []


async def test_anthropic_client_is_configured_when_key_set() -> None:
    """Regression: AnthropicAIClient.is_configured tracks the api_key
    field (lets AIEngine short-circuit before iterating plans)."""
    from app.services.engines.ai.client import AnthropicAIClient
    assert AnthropicAIClient(api_key="").is_configured() is False
    assert AnthropicAIClient(api_key=None).is_configured() is False
    assert AnthropicAIClient(api_key="sk-fake").is_configured() is True


async def test_concurrency_cap_respected(
    tmp_path: Path, session_factory,
) -> None:
    """At most N LLM calls in flight at once."""
    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        # Insert several interface rows pointing to the same file
        await _insert_interface(session, file_path="OrderController.java")
        # Add another interface file
        (tmp_path / "X.java").write_text("class X {}", encoding="utf-8")
        await _insert_interface(
            session, path="/x", handler="com.x.X.foo",
            file_path="X.java", line_number=1,
        )
        (tmp_path / "Y.java").write_text("class Y {}", encoding="utf-8")
        await _insert_interface(
            session, path="/y", handler="com.x.Y.foo",
            file_path="Y.java", line_number=1,
        )
        await session.commit()

    in_flight = 0
    peak = 0
    cap = 2
    lock = asyncio.Lock()

    class _SlowClient:
        calls = 0
        def is_configured(self) -> bool:
            return True
        async def complete(self, *, system, user, model=None):
            nonlocal in_flight, peak
            async with lock:
                in_flight += 1
                peak = max(peak, in_flight)
            await asyncio.sleep(0.02)
            async with lock:
                in_flight -= 1
            return CompletionResult(text='{"findings": []}')

    engine = AIEngine(
        client=_SlowClient(),
        session_factory=session_factory,
        concurrency=cap,
    )
    await engine.scan(tmp_path, service_name="demo")
    assert peak <= cap


async def test_large_file_truncated_in_prompt(
    tmp_path: Path, session_factory,
) -> None:
    """Files exceeding max_file_chars are truncated, not dropped."""
    huge = "x" * 100_000
    (tmp_path / "Huge.java").write_text(huge, encoding="utf-8")
    async with session_factory() as session:
        await _insert_interface(session, file_path="Huge.java", line_number=1)
        await session.commit()

    client = _StubClient()
    engine = AIEngine(
        client=client,
        session_factory=session_factory,
        categories=[OWASP_API01_BOLA],
        max_scope_chars=5_000,
    )
    await engine.scan(tmp_path, service_name="demo")

    [call] = client.calls
    # The user prompt contains the (truncated) code + truncation marker
    assert "[truncated]" in call["user"]
    # Original 100K chars must be far smaller in the prompt now
    assert len(call["user"]) < 50_000


async def test_rules_registry_block_injected_into_prompt(
    tmp_path: Path, session_factory,
) -> None:
    """The rules registry's category-relevant rules must appear in
    the user prompt, sourced from master_rules + ASVS (ADR-0015 §10)."""
    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session)
        await session.commit()

    # Build a stub registry with one known rule per source so we can
    # assert it lands in the prompt.
    from app.services.rules import RuleRecord, RulesRegistry

    class _StubSource:
        def __init__(self, name, records):
            self.name = name
            self._r = records
        def iter_rules(self):
            return list(self._r)

    registry = RulesRegistry()
    registry.register(_StubSource("master_rules", [RuleRecord(
        source="master_rules",
        rule_id="RULE-TEST-1",
        title="Test SQL Inject",
        description="A test rule about authz",
        owasp_refs=("API01:2023",),
        cwes=("CWE-639",),
        license="",
    )]))
    registry.register(_StubSource("asvs", [RuleRecord(
        source="asvs",
        rule_id="v5.0.0-8.1.1",
        title="Authorization documentation",
        description="Verify that authorization documentation exists.",
        asvs_refs=("v5.0.0-8.1.1",),
        license="CC BY-SA 4.0",
    )]))

    client = _StubClient()
    engine = AIEngine(
        client=client,
        session_factory=session_factory,
        categories=[OWASP_API01_BOLA],
        rules_registry=registry,
    )
    await engine.scan(tmp_path, service_name="demo")

    [call] = client.calls
    # Both rules should appear in the user prompt's rules section
    assert "RULE-TEST-1" in call["user"]
    assert "v5.0.0-8.1.1" in call["user"]
    assert "Reference rules" in call["user"]
    # CWE / OWASP / ASVS refs should be visible too
    assert "CWE-639" in call["user"]
    assert "API01:2023" in call["user"]


async def test_empty_rules_registry_results_in_empty_block(
    tmp_path: Path, session_factory,
) -> None:
    """Edge case: if registry has no rules for this category, the prompt
    still works (the rules_block placeholder renders empty)."""
    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session)
        await session.commit()

    from app.services.rules import RulesRegistry
    empty_registry = RulesRegistry()  # no sources

    client = _StubClient()
    engine = AIEngine(
        client=client,
        session_factory=session_factory,
        categories=[OWASP_API01_BOLA],
        rules_registry=empty_registry,
    )
    await engine.scan(tmp_path, service_name="demo")

    [call] = client.calls
    # No rules section header should be present
    assert "Reference rules" not in call["user"]
    # But the rest of the prompt is intact
    assert "OrderController.java" in call["user"]


async def test_rules_block_cached_across_interfaces(
    tmp_path: Path, session_factory,
) -> None:
    """Calling find_relevant_to_category for the same category many
    times is expensive — verify the engine caches it."""
    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session)
        # Add a second interface in the same file
        await _insert_interface(
            session, http_method="GET", path="/api/orders/{id}",
            handler="com.x.OrderController.get",
            file_path="OrderController.java", line_number=15,
        )
        await session.commit()

    from app.services.rules import RuleRecord, RulesRegistry

    call_count = 0

    class _CountingSource:
        name = "master_rules"
        def __init__(self):
            self._r = [RuleRecord(
                source="master_rules", rule_id="R1",
                title="t", description="d",
                owasp_refs=("API01:2023",),
            )]
        def iter_rules(self):
            nonlocal call_count
            call_count += 1
            return list(self._r)

    registry = RulesRegistry()
    registry.register(_CountingSource())

    client = _StubClient()
    engine = AIEngine(
        client=client,
        session_factory=session_factory,
        categories=[OWASP_API01_BOLA],
        rules_registry=registry,
    )
    await engine.scan(tmp_path, service_name="demo")

    # 2 interfaces × 1 category = 2 LLM calls but only 1 iter_rules call
    # (registry indexes once, engine caches block per category)
    assert len(client.calls) == 2
    assert call_count == 1, (
        f"iter_rules called {call_count} times — registry should cache"
    )


# ── AI dual pass (ADR-0015 §7) ──────────────────────────────────────


async def test_engine_name_stamped_on_findings(
    tmp_path: Path, session_factory,
) -> None:
    """The `engine_name` parameter controls the FindingInput.engine field —
    this is what distinguishes Sonnet pass from Opus pass in the findings
    table."""
    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session)
        await session.commit()

    client = _StubClient(response_text=json.dumps({
        "findings": [{
            "rule_id": "ai/owasp_api01_bola/x",
            "severity": "HIGH",
            "line_number": 7,
            "message": "test",
        }]
    }))
    engine = AIEngine(
        client=client,
        session_factory=session_factory,
        categories=[OWASP_API01_BOLA],
        engine_name="ai_sonnet",
    )
    result = await engine.scan(tmp_path, service_name="demo")
    [f] = result.findings
    assert f.engine == "ai_sonnet"


async def test_dual_pass_produces_distinct_dedup_keys(
    tmp_path: Path, session_factory,
) -> None:
    """Same finding from Sonnet vs Opus must have different dedup_keys
    (different `engine` field) so cross-pass agreement is detectable."""
    from app.services.findings import compute_dedup_key

    _populate_service(session_factory, tmp_path)
    async with session_factory() as session:
        await _insert_interface(session)
        await session.commit()

    same_finding_json = json.dumps({
        "findings": [{
            "rule_id": "ai/owasp_api01_bola/no_check",
            "severity": "HIGH",
            "line_number": 7,
            "message": "missing ownership check",
        }]
    })

    sonnet_client = _StubClient(response_text=same_finding_json)
    opus_client = _StubClient(response_text=same_finding_json)

    sonnet_engine = AIEngine(
        client=sonnet_client, session_factory=session_factory,
        categories=[OWASP_API01_BOLA], engine_name="ai_sonnet",
    )
    opus_engine = AIEngine(
        client=opus_client, session_factory=session_factory,
        categories=[OWASP_API01_BOLA], engine_name="ai_opus",
    )

    sonnet_result = await sonnet_engine.scan(tmp_path, service_name="demo")
    opus_result = await opus_engine.scan(tmp_path, service_name="demo")

    [s] = sonnet_result.findings
    [o] = opus_result.findings

    # Different engine names → different dedup_keys → two distinct rows
    assert compute_dedup_key(s) != compute_dedup_key(o)
    # Same rule_id / file / line — only engine differs
    assert s.rule_id == o.rule_id
    assert s.file_path == o.file_path
    assert s.line_number == o.line_number
    assert s.engine == "ai_sonnet"
    assert o.engine == "ai_opus"


async def test_real_scanner_default_includes_both_passes() -> None:
    """RealScanner's default engines include sonnet + opus when dual_pass."""
    from app.core.config import settings
    from app.services.scan import RealScanner
    from app.db.session import get_session_factory

    # Use the real default builder, not custom engines
    # Verify the default list includes two AIEngine instances with distinct names
    # We don't need a real session factory — just inspect _build_default_engines
    # (returns (engines, reviewer) since DISC-002 — the reviewer shares the
    # call-graph provider).
    engines, _reviewer = RealScanner._build_default_engines(get_session_factory())

    ai_engines = [e for e in engines if isinstance(e, AIEngine)]
    engine_names = sorted(e._engine_name for e in ai_engines)
    if settings.AI_ENGINE_DUAL_PASS:
        assert engine_names == ["ai_opus", "ai_sonnet"]
    else:
        assert engine_names == ["ai_sonnet"]


async def test_engine_name_is_public_for_dedup(session_factory):
    """RealScanner's loop / resume / cost rows key off getattr(engine,
    "engine_name", ...). AIEngine must expose it publicly so the two dual-pass
    instances stay distinct instead of both collapsing to the class name
    "AIEngine" (which would collide in scan_engine_runs). Regression for the
    FEAT-009 cost-collision fix."""
    sonnet = AIEngine(session_factory=session_factory, engine_name="ai_sonnet")
    opus = AIEngine(session_factory=session_factory, engine_name="ai_opus")
    assert getattr(sonnet, "engine_name", None) == "ai_sonnet"
    assert getattr(opus, "engine_name", None) == "ai_opus"
    assert sonnet.engine_name != opus.engine_name
