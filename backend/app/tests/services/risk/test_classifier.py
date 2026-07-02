"""Tests for the interface risk classifier (prefilter + LLM + parse)."""
from __future__ import annotations

import pytest

from app.services.risk.classifier import (
    ALLOWED_OP_TYPE,
    ALLOWED_RISK,
    ALLOWED_SENSITIVITY,
    CompositeRiskClassifier,
    LLMRiskClassifier,
    RuleBasedRiskPrefilter,
    _parse_response,
)
from app.services.risk.inputs import InterfaceRiskInput


def _ctx(path: str, handler: str | None = None, method: str = "GET") -> InterfaceRiskInput:
    return InterfaceRiskInput(
        interface_id=1, http_method=method, path=path, handler=handler,
        description=None, handler_code_excerpt="", business_context_excerpt="",
    )


# ── prefilter ─────────────────────────────────────────────────────────


def test_prefilter_error_page_handler() -> None:
    pf = RuleBasedRiskPrefilter()
    r = pf.classify(_ctx("/404", handler="x.ExceptionController.notFound"))
    assert r is not None
    assert r.risk_level == "P2"
    assert r.sensitivity == "public"
    assert r.failed is False


def test_prefilter_numeric_error_path() -> None:
    pf = RuleBasedRiskPrefilter()
    assert pf.classify(_ctx("/500", handler="x.Foo.bar")).risk_level == "P2"


def test_prefilter_infra_endpoint_internal() -> None:
    pf = RuleBasedRiskPrefilter()
    r = pf.classify(_ctx("/actuator/health", handler="x.Health.check"))
    assert r is not None
    assert r.sensitivity == "internal"


def test_prefilter_escalates_auth() -> None:
    pf = RuleBasedRiskPrefilter()
    # auth token endpoint must NOT be short-circuited — escalate to LLM
    assert pf.classify(_ctx("/api/v1/auth/token", handler="x.AuthController.token")) is None


def test_prefilter_escalates_payment() -> None:
    pf = RuleBasedRiskPrefilter()
    assert pf.classify(_ctx("/api/payment/charge", handler="x.PayController.charge")) is None


def test_prefilter_escalates_ordinary_business() -> None:
    pf = RuleBasedRiskPrefilter()
    # ordinary endpoint with no clear low-risk signal → LLM decides
    assert pf.classify(_ctx("/api/v1/widgets/list", handler="x.WidgetController.list")) is None


def test_prefilter_does_not_match_error_in_method_name() -> None:
    pf = RuleBasedRiskPrefilter()
    # getFrontendErrorCodes is a real business endpoint (returns error-code
    # mappings), NOT an error page — must escalate to LLM, not short-circuit.
    r = pf.classify(_ctx(
        "/api/v1/i18n/webErrorCodes",
        handler="x.I18nCenterController.getFrontendErrorCodes",
    ))
    assert r is None


# ── parse + enum validation ───────────────────────────────────────────


def test_parse_valid_json() -> None:
    r = _parse_response(
        '{"risk_level":"P0","sensitivity":"financial","op_type":"write",'
        '"business_summary":"charges a card","reason":"money movement"}',
        where="POST /pay",
    )
    assert r.risk_level == "P0"
    assert r.sensitivity == "financial"
    assert r.op_type == "write"
    assert r.failed is False


def test_parse_strips_code_fence() -> None:
    r = _parse_response(
        '```json\n{"risk_level":"P1","sensitivity":"user-data",'
        '"op_type":"read","business_summary":"x","reason":"y"}\n```',
        where="GET /u",
    )
    assert r.risk_level == "P1"
    assert r.failed is False


def test_parse_off_enum_falls_back_safely() -> None:
    r = _parse_response(
        '{"risk_level":"SUPER_CRITICAL","sensitivity":"nuclear",'
        '"op_type":"yeet","business_summary":"x","reason":"y"}',
        where="GET /x",
    )
    assert r.risk_level in ALLOWED_RISK
    assert r.sensitivity in ALLOWED_SENSITIVITY
    assert r.op_type in ALLOWED_OP_TYPE
    assert r.risk_level == "P2"      # safe default
    assert r.failed is True          # flagged so operators see it


def test_parse_non_json_fails_safe() -> None:
    r = _parse_response("I cannot classify this endpoint.", where="GET /x")
    assert r.failed is True
    assert r.risk_level == "P2"


# ── composite + LLM with stub client ──────────────────────────────────


class _StubResult:
    def __init__(self, text: str, failed: bool = False) -> None:
        self.text = text
        self.failed = failed
        self.failure_reason = None


class _StubClient:
    def __init__(self, text: str, *, configured: bool = True, failed: bool = False) -> None:
        self._text = text
        self._configured = configured
        self._failed = failed

    def is_configured(self) -> bool:
        return self._configured

    async def complete(self, *, system: str, user: str, model=None):
        return _StubResult(self._text, failed=self._failed)


async def test_llm_classifier_with_stub() -> None:
    client = _StubClient(
        '{"risk_level":"P0","sensitivity":"admin","op_type":"admin",'
        '"business_summary":"deletes tenant","reason":"destructive admin"}'
    )
    clf = LLMRiskClassifier(client=client)
    r = await clf.classify(_ctx("/tenant/delete", handler="x.TenantController.delete", method="POST"))
    assert r.risk_level == "P0"
    assert r.op_type == "admin"


async def test_llm_classifier_unconfigured_defaults() -> None:
    clf = LLMRiskClassifier(client=_StubClient("", configured=False))
    r = await clf.classify(_ctx("/x"))
    assert r.failed is True
    assert r.risk_level == "P2"


async def test_composite_prefilter_short_circuits_llm() -> None:
    # If the prefilter handles it, the LLM (which would raise) is never called.
    class _BoomClient:
        def is_configured(self): return True
        async def complete(self, **kw): raise AssertionError("LLM should not be called")
    comp = CompositeRiskClassifier(llm=LLMRiskClassifier(client=_BoomClient()))
    r = await comp.classify(_ctx("/404", handler="x.ExceptionController.notFound"))
    assert r.risk_level == "P2"
    assert r.reason.startswith("rule:")
