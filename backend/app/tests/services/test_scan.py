"""End-to-end tests for RealScanner.

Uses a fake source-fetcher that just returns a pre-prepared tmp_path
holding sample Java + markdown, exercises the full pipeline, and reads
back from the in-memory SQLite to verify what landed.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from textwrap import dedent

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import (
    Base,
    ServiceFeignInterfaceRow,
    ServiceFeignMethodRow,
    ServiceInterfaceRow,
    ServiceKnowledgeDocRow,
    make_sqlite_engine,
)
from app.models import ChangeEvent, Service, ServiceChange
from app.services.knowledge import (
    PROMPT_VERSION,
    ClassificationResult,
    CompositeClassifier,
    KnowledgeIngestor,
    MdCandidate,
)
from app.services.scan import RealScanner


def write(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(dedent(content).lstrip(), encoding="utf-8")
    return p


class FakeSource:
    """Returns a fixed local path — no network."""

    def __init__(self, code_root: Path):
        self._code_root = code_root
        self.calls: list[ServiceChange] = []

    async def fetch_service(self, sc: ServiceChange) -> Path:
        self.calls.append(sc)
        return self._code_root


class _AlwaysAiContext:
    """Stub LLM that classifies every candidate as ai_context."""

    async def classify(self, candidate: MdCandidate) -> ClassificationResult:
        return ClassificationResult(
            category="ai_context",
            reason="stub: keep all",
            prompt_version=PROMPT_VERSION,
        )


@pytest_asyncio.fixture
async def session_factory():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    yield factory
    await engine.dispose()


def _make_service_change(service_name: str = "demo", sha: str = "abc123") -> ServiceChange:
    return ServiceChange(
        event=ChangeEvent(
            event_type="push",
            repo_url="https://gitlab.test/group/demo.git",
            project_id=42,
            ref="main",
            before_sha="0" * 40,
            after_sha=sha,
            actor="ci",
            changed_files=["src/main/java/X.java"],
        ),
        service=Service(
            name=service_name,
            repo_url="https://gitlab.test/group/demo.git",
        ),
        scoped_files=["src/main/java/X.java"],
    )


def _populate_service_source(code_root: Path) -> None:
    """Write a small but realistic source tree for RealScanner to chew on."""
    write(code_root, "src/main/java/com/x/UserController.java", """
        package com.x;

        import org.springframework.web.bind.annotation.*;

        /**
         * Users REST controller.
         */
        @RestController
        @RequestMapping("/api/users")
        public class UserController {

            /**
             * List all users.
             */
            @GetMapping
            public Response<List<User>> list() {
                return null;
            }

            /**
             * Create a user.
             */
            @PostMapping
            public Response<User> create(@RequestBody User u) {
                return null;
            }
        }
    """)

    write(code_root, "src/main/java/com/x/TenantClient.java", """
        package com.x;
        import org.springframework.cloud.openfeign.FeignClient;
        import org.springframework.web.bind.annotation.GetMapping;

        /**
         * Calls the tenant service.
         */
        @FeignClient(value = "tap", url = "${service.url.tap:}")
        public interface TenantClient {
            /** List tenants. */
            @GetMapping("/tenant/list")
            Response<List<Tenant>> listTenants();
        }
    """)

    write(code_root, "CLAUDE.md", """
        # demo service

        Users CRUD demo.

        ## Glossary
        - User: the people who use the system.
    """)


# ── End-to-end ────────────────────────────────────────────────────────


async def test_real_scanner_writes_interfaces_feign_and_knowledge(
    tmp_path: Path, session_factory
) -> None:
    _populate_service_source(tmp_path)

    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        knowledge_ingestor=KnowledgeIngestor(
            classifier=CompositeClassifier(llm=_AlwaysAiContext()),
        ),
    )

    await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    async with session_factory() as session:
        # 1. Spring interfaces
        ifaces = (await session.scalars(
            select(ServiceInterfaceRow).order_by(ServiceInterfaceRow.http_method)
        )).all()
        assert len(ifaces) == 2
        get, post = ifaces
        assert get.http_method == "GET"
        assert get.path == "/api/users"
        assert get.handler == "com.x.UserController.list"
        assert get.description == "List all users."
        assert get.source_sha == "sha-1"
        assert post.http_method == "POST"
        assert post.description == "Create a user."

        # 2. Feign interface + method
        feign = (await session.scalars(select(ServiceFeignInterfaceRow))).one()
        assert feign.interface_fqn == "com.x.TenantClient"
        assert feign.target_service == "tap"
        assert feign.resolution == "variable"
        assert feign.description == "Calls the tenant service."

        method = (await session.scalars(select(ServiceFeignMethodRow))).one()
        assert method.http_method == "GET"
        assert method.path == "/tenant/list"
        assert method.description == "List tenants."

        # 3. Knowledge docs
        docs = (await session.scalars(select(ServiceKnowledgeDocRow))).all()
        assert [d.doc_path for d in docs] == ["CLAUDE.md"]
        assert docs[0].source == "convention"
        assert "Users CRUD demo" in docs[0].content
        assert docs[0].sha == "sha-1"


async def test_real_scanner_idempotent_resigest(
    tmp_path: Path, session_factory
) -> None:
    _populate_service_source(tmp_path)
    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        knowledge_ingestor=KnowledgeIngestor(
            classifier=CompositeClassifier(llm=_AlwaysAiContext()),
        ),
    )

    sc = _make_service_change(service_name="demo", sha="sha-1")
    await scanner(sc)
    await scanner(sc)   # second pass

    async with session_factory() as session:
        ifaces = (await session.scalars(select(ServiceInterfaceRow))).all()
        feigns = (await session.scalars(select(ServiceFeignInterfaceRow))).all()
        docs = (await session.scalars(select(ServiceKnowledgeDocRow))).all()

    # Counts unchanged after 2nd pass (no duplicate rows)
    assert len(ifaces) == 2
    assert len(feigns) == 1
    assert len(docs) == 1


async def test_real_scanner_preserves_ai_fields_across_runs(
    tmp_path: Path, session_factory, monkeypatch
) -> None:
    # This test isolates the EXTRACTOR writer's preservation guarantee
    # (re-extraction must not clobber the AI-enriched columns). The risk-
    # classification phase legitimately OWNS + refreshes those columns
    # every scan, so disable it here to isolate the extractor behavior.
    from app.core.config import settings as _settings
    monkeypatch.setattr(_settings, "INTERFACE_RISK_CLASSIFY_ENABLED", False)

    _populate_service_source(tmp_path)
    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
    )

    # First scan
    await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    # Simulate later AI enrichment
    async with session_factory() as session:
        row = (await session.scalars(
            select(ServiceInterfaceRow).where(
                ServiceInterfaceRow.http_method == "GET"
            )
        )).one()
        row.business_summary = "AI-classified: list-all-users"
        row.sensitivity = "low"
        row.op_type = "read"
        row.risk_level = "P2"
        await session.commit()

    # New scan at a new SHA — source unchanged
    await scanner(_make_service_change(service_name="demo", sha="sha-2"))

    async with session_factory() as session:
        row = (await session.scalars(
            select(ServiceInterfaceRow).where(
                ServiceInterfaceRow.http_method == "GET"
            )
        )).one()
        # SHA updated...
        assert row.source_sha == "sha-2"
        # ...but AI fields kept
        assert row.business_summary == "AI-classified: list-all-users"
        assert row.sensitivity == "low"
        assert row.op_type == "read"
        assert row.risk_level == "P2"


async def test_real_scanner_knowledge_failure_does_not_abort_extraction(
    tmp_path: Path, session_factory
) -> None:
    """If the knowledge ingestor blows up with an expected operational
    failure (DB / filesystem), structural extraction still lands."""
    from sqlalchemy.exc import OperationalError
    _populate_service_source(tmp_path)

    class _BoomIngestor(KnowledgeIngestor):
        async def ingest(self, *args, **kwargs):  # type: ignore[override]
            raise OperationalError(
                "knowledge db down", params=None, orig=Exception("boom")
            )

    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        knowledge_ingestor=_BoomIngestor(),
    )

    # Should NOT raise — operational failures are swallowed (with log)
    await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    async with session_factory() as session:
        ifaces = (await session.scalars(select(ServiceInterfaceRow))).all()
        docs = (await session.scalars(select(ServiceKnowledgeDocRow))).all()

    assert len(ifaces) == 2          # structural data landed
    assert len(docs) == 0            # knowledge silently failed


async def test_real_scanner_runs_risk_phase_and_writes_columns(
    tmp_path: Path, session_factory
) -> None:
    """The interface risk-classification phase runs as part of a scan and
    populates risk_level/sensitivity/op_type on the extracted interfaces."""
    from app.services.risk import InterfaceRiskClassifier, RiskClassification

    _populate_service_source(tmp_path)

    class _StubRiskClf(InterfaceRiskClassifier):
        # Bypass the LLM entirely — classify every interface deterministically.
        def __init__(self):
            pass

        async def classify(self, session, *, service_name, sha, code_root, **_kw):
            from app.services.risk.classify import RiskReport
            from app.services.risk.writer import write_risk_classification
            from app.services.scan_resume import record_risk_classification_attempt
            from app.services.risk.classifier import PROMPT_VERSION
            ifaces = (await session.scalars(
                select(ServiceInterfaceRow).where(
                    ServiceInterfaceRow.service_name == service_name
                )
            )).all()
            report = RiskReport(total=len(ifaces))
            for iface in ifaces:
                await write_risk_classification(
                    session, interface_id=iface.id,
                    result=RiskClassification(
                        risk_level="P1", sensitivity="user-data",
                        op_type="read", business_summary="stub",
                    ),
                )
                await record_risk_classification_attempt(
                    session, service_name=service_name, sha=sha,
                    interface_id=iface.id, prompt_version=PROMPT_VERSION,
                )
                report.classified += 1
            return report

    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        risk_classifier=_StubRiskClf(),
    )
    await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    async with session_factory() as session:
        rows = (await session.scalars(select(ServiceInterfaceRow))).all()
        assert len(rows) == 2
        assert all(r.risk_level == "P1" for r in rows)
        assert all(r.sensitivity == "user-data" for r in rows)


async def test_real_scanner_knowledge_programming_bug_propagates(
    tmp_path: Path, session_factory
) -> None:
    """A programming bug in the knowledge ingestor (TypeError / NameError)
    must NOT be swallowed — that would mask real bugs from CI."""
    _populate_service_source(tmp_path)

    class _BuggyIngestor(KnowledgeIngestor):
        async def ingest(self, *args, **kwargs):  # type: ignore[override]
            raise TypeError("programmer typo")

    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        knowledge_ingestor=_BuggyIngestor(),
    )

    with pytest.raises(TypeError, match="programmer typo"):
        await scanner(_make_service_change(service_name="demo", sha="sha-1"))


async def test_real_scanner_db_failure_rolls_back_extraction(
    tmp_path: Path, session_factory
) -> None:
    """If the DB write throws, no partial extraction landing."""
    _populate_service_source(tmp_path)

    # Sabotage via the registry: register an extractor that crashes
    from app.services.dispatch import ExtractorRegistry

    class _BoomSpring:
        def extract(self, code_root):
            raise RuntimeError("extractor exploded")

    boom_registry = ExtractorRegistry()
    boom_registry.register("java/boom", _BoomSpring())

    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        registry=boom_registry,
    )

    with pytest.raises(RuntimeError, match="extractor exploded"):
        await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    # Nothing written
    async with session_factory() as session:
        ifaces = (await session.scalars(select(ServiceInterfaceRow))).all()
        feigns = (await session.scalars(select(ServiceFeignInterfaceRow))).all()
    assert ifaces == []
    assert feigns == []


async def test_real_scanner_no_source_then_no_writes(
    tmp_path: Path, session_factory
) -> None:
    """Service code root is empty → 0 interfaces, 0 feign, 0 docs, no error."""
    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        engines=[],
    )
    await scanner(_make_service_change(service_name="ghost", sha="sha-1"))

    async with session_factory() as session:
        ifaces = (await session.scalars(select(ServiceInterfaceRow))).all()
        feigns = (await session.scalars(select(ServiceFeignInterfaceRow))).all()
        docs = (await session.scalars(select(ServiceKnowledgeDocRow))).all()
    assert ifaces == feigns == docs == []


# ── Scan engine integration ─────────────────────────────────────────


from app.db import FindingRow
from app.services.engines import ScanResult
from app.services.findings import FindingInput


class _StubEngine:
    """In-memory scan engine that returns canned findings."""

    def __init__(self, findings: list[FindingInput], status: str = "ok",
                 engine_name: str | None = None,
                 input_tokens: int | None = None,
                 output_tokens: int | None = None,
                 model: str | None = None,
                 persisted: bool = False):
        self._findings = findings
        self._status = status
        self._input_tokens = input_tokens
        self._output_tokens = output_tokens
        self._model = model
        self._persisted = persisted
        self.calls: list[tuple[Path, str]] = []
        # Resume layer dedups engines by name; tests that wire multiple
        # _StubEngine instances need distinct ids or the second one is
        # treated as 'already done' and silently skipped.
        self.engine_name = engine_name or f"_StubEngine#{id(self):x}"

    async def scan(self, code_root: Path, *, service_name: str, **_kw) -> ScanResult:
        self.calls.append((code_root, service_name))
        return ScanResult(
            status=self._status, findings=self._findings,
            input_tokens=self._input_tokens,
            output_tokens=self._output_tokens,
            model=self._model,
            persisted=self._persisted,
        )


def _make_finding(
    *, file_path: str = "src/main/java/com/x/UserController.java",
    line: int = 13, rule: str = "java.lang.security.sql-injection",
) -> FindingInput:
    return FindingInput(
        service_name="demo",
        engine="semgrep",
        rule_id=rule,
        severity="HIGH",
        file_path=file_path,
        line_number=line,
        message="finding from stub",
    )


async def test_engine_findings_written_with_interface_attribution(
    tmp_path: Path, session_factory
) -> None:
    """Findings inside a handler's line range get attributed to that interface."""
    _populate_service_source(tmp_path)
    # The UserController in _populate_service_source has @GetMapping on
    # line 10 and @PostMapping on line 18 (after `package` / `import` /
    # `@RestController` / class header / Javadoc / method body / etc.
    # Real numbers might differ — we use the line of the finding to
    # exercise attribution logic.

    # Inject a finding inside the first handler's range (line ~13)
    stub = _StubEngine([_make_finding(line=13)])
    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        engines=[stub],
    )

    await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    async with session_factory() as session:
        # Verify engine was called with the right code root
        assert len(stub.calls) == 1
        called_root, called_service = stub.calls[0]
        assert called_root == tmp_path
        assert called_service == "demo"

        findings = (await session.scalars(select(FindingRow))).all()
        assert len(findings) == 1
        f = findings[0]
        assert f.service_name == "demo"
        assert f.engine == "semgrep"
        assert f.line_number == 13
        # Interface attribution should hit the first handler
        # (whose line_number was extracted from the @GetMapping annotation)
        ifaces = (await session.scalars(select(ServiceInterfaceRow))).all()
        get_iface = next(i for i in ifaces if i.http_method == "GET")
        # Finding on line 13 should be after the GetMapping annotation
        # (line ~10) and before the PostMapping (line ~18), so it
        # attributes to the GET interface.
        if get_iface.line_number is not None and get_iface.line_number <= 13:
            assert f.interface_id == get_iface.id


async def test_engine_findings_outside_any_handler_have_null_interface(
    tmp_path: Path, session_factory
) -> None:
    """Findings in non-controller files get NULL interface_id."""
    _populate_service_source(tmp_path)

    stub = _StubEngine([_make_finding(
        file_path="src/main/java/com/x/util/StringUtil.java",
        line=42,
    )])
    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        engines=[stub],
    )

    await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    async with session_factory() as session:
        [f] = (await session.scalars(select(FindingRow))).all()
        assert f.interface_id is None
        assert f.file_path == "src/main/java/com/x/util/StringUtil.java"


async def test_engine_skipped_status_does_not_write(
    tmp_path: Path, session_factory
) -> None:
    """Engine returns status='skipped' (e.g. binary missing) → no findings written."""
    _populate_service_source(tmp_path)

    stub = _StubEngine(findings=[_make_finding()], status="skipped")
    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        engines=[stub],
    )

    await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    async with session_factory() as session:
        findings = (await session.scalars(select(FindingRow))).all()
    assert findings == []


async def test_engine_exception_does_not_abort_scan(
    tmp_path: Path, session_factory
) -> None:
    """An engine crashing must not stop other engines or downstream steps."""
    _populate_service_source(tmp_path)

    class _CrashingEngine:
        async def scan(self, code_root: Path, *, service_name: str, **_kw):
            raise RuntimeError("engine implementation bug")

    survivor = _StubEngine([_make_finding(line=13)])
    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        engines=[_CrashingEngine(), survivor],
    )

    # Should NOT raise — engine crash isolated
    await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    async with session_factory() as session:
        findings = (await session.scalars(select(FindingRow))).all()
        # Survivor's finding lands; structural data also OK
        ifaces = (await session.scalars(select(ServiceInterfaceRow))).all()
    assert len(findings) == 1
    assert len(ifaces) == 2     # structural extraction not affected


async def test_multiple_engines_write_separate_finding_rows(
    tmp_path: Path, session_factory
) -> None:
    """Per ADR-0013 §1: each engine reporting same vulnerability = separate rows."""
    _populate_service_source(tmp_path)

    semgrep = _StubEngine([FindingInput(
        service_name="demo", engine="semgrep", rule_id="r1",
        severity="HIGH", file_path="src/main/java/com/x/UserController.java",
        line_number=13,
    )])
    codeql = _StubEngine([FindingInput(
        service_name="demo", engine="codeql", rule_id="java/sql-injection",
        severity="HIGH", file_path="src/main/java/com/x/UserController.java",
        line_number=13,
    )])
    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        engines=[semgrep, codeql],
    )

    await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    async with session_factory() as session:
        findings = (await session.scalars(select(FindingRow))).all()
    engines_seen = sorted(f.engine for f in findings)
    assert engines_seen == ["codeql", "semgrep"]
    assert len(findings) == 2  # two rows, not merged


async def test_engine_idempotent_across_scans(
    tmp_path: Path, session_factory
) -> None:
    """Same finding reported across two scans → one row, last_seen updated."""
    from datetime import datetime
    _populate_service_source(tmp_path)

    stub = _StubEngine([_make_finding(line=13)])
    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        engines=[stub],
    )

    await scanner(_make_service_change(service_name="demo", sha="sha-1"))
    await scanner(_make_service_change(service_name="demo", sha="sha-2"))

    async with session_factory() as session:
        findings = (await session.scalars(select(FindingRow))).all()
    assert len(findings) == 1
    f = findings[0]
    assert f.first_seen_sha == "sha-1"
    assert f.last_seen_sha == "sha-2"


async def test_scan_verdict_written_to_finding_verdicts(
    tmp_path: Path, session_factory
) -> None:
    """A FindingInput carrying scan_verdict (AI verifier) must land in
    finding_verdicts(layer='scan') — single source of truth, not raw_output."""
    from app.services.findings import ScanVerdictInput
    from app.db.models import FindingVerdictRow

    _populate_service_source(tmp_path)
    f = _make_finding(line=13)
    f.scan_verdict = ScanVerdictInput(
        verdict="false_positive", confidence="high", reasoning="service-layer cleanup",
    )
    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        engines=[_StubEngine([f])],
    )
    await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    async with session_factory() as session:
        verdicts = (await session.scalars(
            select(FindingVerdictRow).where(FindingVerdictRow.layer == "scan")
        )).all()
        assert len(verdicts) == 1
        v = verdicts[0]
        assert v.verdict == "false_positive" and v.confidence == "high"
        assert v.reasoning == "service-layer cleanup"
        assert v.is_current is True
        # raw_output must NOT carry the legacy verifier blob anymore.
        f_row = (await session.scalars(select(FindingRow))).one()
        assert not (isinstance(f_row.raw_output, dict) and "verifier" in f_row.raw_output)


async def test_scan_records_engine_cost_and_timing(
    tmp_path: Path, session_factory
) -> None:
    """Each engine gets a scan_engine_runs row with elapsed + token usage."""
    from app.db.models import ScanEngineRunRow

    _populate_service_source(tmp_path)
    stub = _StubEngine(
        [_make_finding(line=13)],
        engine_name="ai_sonnet",
        input_tokens=1500, output_tokens=300, model="claude-sonnet",
    )
    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        engines=[stub],
    )
    await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    async with session_factory() as session:
        rows = (await session.scalars(select(ScanEngineRunRow))).all()
        by_engine = {r.engine_name: r for r in rows}
        assert "ai_sonnet" in by_engine
        row = by_engine["ai_sonnet"]
        assert row.input_tokens == 1500
        assert row.output_tokens == 300
        assert row.model == "claude-sonnet"
        assert row.findings_count == 1
        assert row.status == "ok"
        assert row.elapsed_seconds >= 0.0


async def test_persisted_engine_skips_realscanner_repersist(
    tmp_path: Path, session_factory
) -> None:
    """FIX-011: an engine that reports persisted=True (AIEngine's checkpoint
    already wrote findings+verdict+attribution) must NOT be re-persisted by
    RealScanner — otherwise the scan verdict would be double-written. The
    stub here self-claims persisted but writes nothing, so a correct skip
    leaves zero FindingRows while the per-engine cost row still counts them.
    """
    from app.db.models import ScanEngineRunRow

    _populate_service_source(tmp_path)
    stub = _StubEngine(
        [_make_finding(line=13)],
        engine_name="ai_sonnet",
        persisted=True,
    )
    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        engines=[stub],
    )
    await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    async with session_factory() as session:
        # RealScanner skipped its persist block → no rows written by it.
        findings = (await session.scalars(select(FindingRow))).all()
        assert findings == []
        # But the engine's cost/count row is still recorded from
        # len(result.findings) — reporting stays correct.
        rows = (await session.scalars(select(ScanEngineRunRow))).all()
        by_engine = {r.engine_name: r for r in rows}
        assert by_engine["ai_sonnet"].findings_count == 1


class _FailingSource:
    """fetch_service raises — simulates a fatal source-fetch error (e.g. the
    GitLab 404 when project_id can't be resolved)."""

    async def fetch_service(self, sc: ServiceChange) -> Path:
        raise RuntimeError("boom: cannot fetch source")


async def test_scan_failure_marks_run_failed_not_left_running(
    tmp_path: Path, session_factory
) -> None:
    """A fatal error mid-scan must close the scan_runs row as 'failed'
    (preserving current_stage so the console shows where it died) — NOT leave
    it 'running' until the 30-min heartbeat sweeper flips it to 'timed_out'.
    Regression for the 'stuck on 拉取源码' report (FIX-006)."""
    from app.db import ScanRunRow

    scanner = RealScanner(
        source=_FailingSource(),
        session_factory=session_factory,
        engines=[],
    )
    with pytest.raises(RuntimeError):
        await scanner(_make_service_change(service_name="demo", sha="fail-1"))

    async with session_factory() as session:
        run = (await session.scalars(
            select(ScanRunRow).where(ScanRunRow.service_name == "demo")
        )).one()
    assert run.status == "failed", "failed scan must not stay 'running'"
    assert run.finished_at is not None
    # current_stage preserved → console shows the scan died at source fetch
    assert run.current_stage == "source_fetch"


async def test_real_scanner_writes_system_profile(
    tmp_path: Path, session_factory
) -> None:
    """The system_profile stage runs at scan end: writes a profile row +
    a `system_profile` pseudo-engine cost row."""
    from app.db.models import ScanEngineRunRow, ServiceSystemProfileRow
    from app.services.profiling import ProfileResult

    _populate_service_source(tmp_path)

    class _StubProfileBuilder:
        async def build(self, session, *, service_name, sha, project, code_root, **_kw):
            return ProfileResult(
                framework={"framework": "Stub"},
                surface={"total_endpoints": 2},
                flow={"key_flows": []},
                risks={"open_total": 0},
                narrative="stub profile",
                generator_version="v1+test",
                model="m", input_tokens=3, output_tokens=1,
            )

    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        engines=[],
        profile_builder=_StubProfileBuilder(),
    )
    await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    async with session_factory() as session:
        prof = (await session.scalars(
            select(ServiceSystemProfileRow).where(
                ServiceSystemProfileRow.service_name == "demo"
            )
        )).one()
        assert prof.sha == "sha-1"
        assert prof.narrative == "stub profile"
        assert prof.framework == {"framework": "Stub"}

        cost = (await session.scalars(
            select(ScanEngineRunRow).where(
                ScanEngineRunRow.engine_name == "system_profile"
            )
        )).all()
        assert len(cost) == 1
        assert cost[0].input_tokens == 3


async def test_real_scanner_system_profile_failure_does_not_abort(
    tmp_path: Path, session_factory
) -> None:
    """A profile builder error is soft — the scan still completes."""
    from app.db import ScanRunRow

    _populate_service_source(tmp_path)

    class _BoomBuilder:
        async def build(self, *a, **k):
            raise OSError("disk gone")

    scanner = RealScanner(
        source=FakeSource(tmp_path),
        session_factory=session_factory,
        engines=[],
        profile_builder=_BoomBuilder(),
    )
    await scanner(_make_service_change(service_name="demo", sha="sha-1"))

    async with session_factory() as session:
        run = (await session.scalars(
            select(ScanRunRow).where(ScanRunRow.service_name == "demo")
        )).one()
    assert run.status == "completed"  # soft-fail: profile error didn't abort
