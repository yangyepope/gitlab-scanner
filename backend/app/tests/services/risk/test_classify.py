"""End-to-end test for the interface risk classification phase."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import (
    Base,
    ServiceInterfaceRow,
    make_sqlite_engine,
)
from app.db.models import InterfaceRiskRunRow
from app.services.risk import InterfaceRiskClassifier, RiskClassification
from app.services.risk.classifier import CLASSIFY_VERSION


@pytest_asyncio.fixture
async def session() -> AsyncSession:  # type: ignore[misc]
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as s:
        yield s
    await engine.dispose()


class _StubRiskClassifier:
    """Deterministic — maps by path, no LLM."""

    async def classify(self, ctx) -> RiskClassification:
        if "pay" in ctx.path:
            return RiskClassification(
                risk_level="P0", sensitivity="financial", op_type="write",
                business_summary="payment", reason="stub", failed=False,
            )
        return RiskClassification(
            risk_level="P2", sensitivity="public", op_type="read",
            business_summary="readonly", reason="stub", failed=False,
        )


class _StubProvider:
    """No-op call-graph provider — empty reachable set (whole-file scope
    not needed for the stub classifier)."""

    async def reachable_from(self, *, code_root, interface):
        return []


async def _seed(session: AsyncSession) -> None:
    now = datetime.now()
    session.add_all([
        ServiceInterfaceRow(
            service_name="svc", http_method="POST", path="/api/pay/charge",
            handler="x.PayController.charge", extracted_at=now,
        ),
        ServiceInterfaceRow(
            service_name="svc", http_method="GET", path="/api/items",
            handler="x.ItemController.list", extracted_at=now,
        ),
    ])
    await session.commit()


async def test_risk_phase_writes_four_columns(
    session: AsyncSession, tmp_path: Path
) -> None:
    await _seed(session)
    clf = InterfaceRiskClassifier(
        classifier=_StubRiskClassifier(), provider=_StubProvider(),
    )
    report = await clf.classify(
        session, service_name="svc", sha="sha-1", code_root=tmp_path,
    )
    await session.commit()

    assert report.total == 2
    assert report.classified == 2
    assert report.skipped_resume == 0

    rows = {
        r.path: r for r in (await session.scalars(
            select(ServiceInterfaceRow).where(ServiceInterfaceRow.service_name == "svc")
        )).all()
    }
    pay = rows["/api/pay/charge"]
    assert pay.risk_level == "P0"
    assert pay.sensitivity == "financial"
    assert pay.op_type == "write"
    assert pay.business_summary == "payment"
    assert rows["/api/items"].risk_level == "P2"


async def test_risk_phase_skips_human_locked(
    session: AsyncSession, tmp_path: Path
) -> None:
    """FEAT-022: an interface an operator locked is excluded from
    classification so the AI can't clobber the human judgement."""
    await _seed(session)
    # Operator locked the payment endpoint with a hand-set risk_level.
    pay = (await session.scalars(
        select(ServiceInterfaceRow).where(
            ServiceInterfaceRow.path == "/api/pay/charge"
        )
    )).one()
    pay.human_locked = True
    pay.risk_level = "P1"          # deliberately different from the stub's P0
    await session.commit()

    clf = InterfaceRiskClassifier(
        classifier=_StubRiskClassifier(), provider=_StubProvider(),
    )
    report = await clf.classify(
        session, service_name="svc", sha="sha-1", code_root=tmp_path,
    )
    await session.commit()

    assert report.total == 2
    assert report.classified == 1          # only the unlocked one ran
    assert report.skipped_resume == 1

    rows = {
        r.path: r for r in (await session.scalars(
            select(ServiceInterfaceRow).where(
                ServiceInterfaceRow.service_name == "svc"
            )
        )).all()
    }
    # Locked row kept the human value, NOT the stub's P0.
    assert rows["/api/pay/charge"].risk_level == "P1"
    assert rows["/api/items"].risk_level == "P2"


async def test_risk_phase_resume_skips_done(
    session: AsyncSession, tmp_path: Path
) -> None:
    await _seed(session)
    clf = InterfaceRiskClassifier(
        classifier=_StubRiskClassifier(), provider=_StubProvider(),
    )
    # First run classifies both.
    r1 = await clf.classify(session, service_name="svc", sha="sha-1", code_root=tmp_path)
    await session.commit()
    assert r1.classified == 2

    # Resume rows recorded.
    runs = (await session.scalars(
        select(InterfaceRiskRunRow).where(InterfaceRiskRunRow.service_name == "svc")
    )).all()
    assert len(runs) == 2
    assert all(r.prompt_version == CLASSIFY_VERSION for r in runs)

    # Second run skips everything (same sha + prompt_version).
    r2 = await clf.classify(session, service_name="svc", sha="sha-1", code_root=tmp_path)
    await session.commit()
    assert r2.classified == 0
    assert r2.skipped_resume == 2


def test_classify_version_folds_in_logic_fingerprint() -> None:
    """CLASSIFY_VERSION must embed a fingerprint of the classification logic
    (prefilter regexes + prompt), so a rule change invalidates stale
    (service, sha) resume rows and forces a re-judge (FIX-007). Guards against
    reverting to a bare, logic-agnostic version string."""
    from app.services.risk import classifier as clf_mod

    assert clf_mod.CLASSIFY_VERSION.startswith(clf_mod.PROMPT_VERSION + "+")
    base, fp = clf_mod.CLASSIFY_VERSION.split("+", 1)
    assert len(fp) >= 6  # non-trivial fingerprint

    # Recomputing with a mutated prefilter rule yields a DIFFERENT version.
    import hashlib
    mutated = hashlib.sha256(
        "\x1f".join([
            clf_mod.PROMPT_VERSION,
            clf_mod._ERROR_HANDLER_RE.pattern + "MUTATED",
            clf_mod._ERROR_PATH_RE.pattern,
            clf_mod._INFRA_PATH_RE.pattern,
            clf_mod._ESCALATE_RE.pattern,
            clf_mod._SYSTEM_PROMPT,
        ]).encode("utf-8")
    ).hexdigest()[:8]
    assert mutated != fp, "rule change must change the fingerprint"
