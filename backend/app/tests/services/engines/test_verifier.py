"""Tests for the adversarial finding verifier (task #179)."""
from __future__ import annotations

import pytest

from app.services.engines.ai.client import CompletionResult
from app.services.engines.ai.verifier import (
    VerificationResult,
    VERIFIER_SYSTEM_PROMPT,
    VERIFIER_USER_TEMPLATE,
    verify_finding,
)


# ── Result parsing ────────────────────────────────────────────────────


def test_parse_bare_json() -> None:
    r = VerificationResult.parse(
        '{"refuted": true, "reason": "service-layer overwrite", '
        '"confidence": "high"}'
    )
    assert r is not None
    assert r.refuted is True
    assert "overwrite" in r.reason
    assert r.confidence == "high"


def test_parse_fenced_json() -> None:
    """Inherits the tolerant parse_json_response() from client.py."""
    raw = '```json\n{"refuted": false, "reason": "real bug"}\n```'
    r = VerificationResult.parse(raw)
    assert r is not None
    assert r.refuted is False
    assert r.confidence == "medium"  # default when omitted


def test_parse_normalises_unknown_confidence() -> None:
    r = VerificationResult.parse(
        '{"refuted": true, "reason": "x", "confidence": "weird"}'
    )
    assert r is not None
    assert r.confidence == "medium"


def test_parse_returns_none_on_garbage() -> None:
    assert VerificationResult.parse("not json at all") is None
    assert VerificationResult.parse("") is None


def test_parse_returns_none_on_non_dict() -> None:
    assert VerificationResult.parse('["array", "not", "dict"]') is None


def test_error_factory_returns_non_refuted() -> None:
    """On verifier error we must KEEP findings — losing real bugs is
    worse than over-reporting."""
    r = VerificationResult.error("network-broken")
    assert r.refuted is False
    assert "network-broken" in r.reason
    assert r.confidence == "low"


# ── verify_finding end-to-end with a stub client ────────────────────


class _StubClient:
    def __init__(self, response_text: str | None = None, failed: bool = False):
        self._response_text = response_text or ""
        self._failed = failed
        self.calls: list[tuple[str, str]] = []

    def is_configured(self) -> bool:
        return True

    async def complete(self, *, system: str, user: str) -> CompletionResult:
        self.calls.append((system, user))
        if self._failed:
            return CompletionResult(text="", failed=True,
                                    failure_reason="stub-failure")
        return CompletionResult(text=self._response_text)


@pytest.mark.asyncio
async def test_verify_refutes_with_service_layer_evidence() -> None:
    client = _StubClient(
        '{"refuted": true, '
        '"reason": "service.addLanguage line 75 setIsDefault(0)", '
        '"confidence": "high"}'
    )
    r = await verify_finding(
        client,
        engine="ai_sonnet",
        rule_id="ai/owasp_api03_bopla/mass-assignment-language-add",
        severity="MEDIUM",
        file_path="LanguageController.java",
        line_number=58,
        cwe_id="CWE-915",
        message="caller can inject isDefault=1",
        code="// (code here)",
        service_context="(deployment context)",
    )
    assert r.refuted is True
    assert "setIsDefault" in r.reason
    # Verifier system prompt embedded in the call
    assert "REFUTE" in client.calls[0][0]
    # User prompt includes the finding being verified
    assert "mass-assignment" in client.calls[0][1]


@pytest.mark.asyncio
async def test_verify_confirms_real_finding() -> None:
    client = _StubClient(
        '{"refuted": false, '
        '"reason": "default secret reachable, no mitigation found", '
        '"confidence": "high"}'
    )
    r = await verify_finding(
        client,
        engine="ai_sonnet",
        rule_id="ai/owasp_api02_broken_authentication/default-inner-secret",
        severity="HIGH",
        file_path="TapConnectorController.java",
        line_number=40,
        cwe_id="CWE-798",
        message="default inner-secret 'paraview' allows impersonation",
        code="// (code here)",
        service_context="(deployment: single admin, internal)",
    )
    assert r.refuted is False
    assert "no mitigation" in r.reason


@pytest.mark.asyncio
async def test_verify_handles_llm_failure_keeps_finding() -> None:
    """A failed LLM call must NOT cause the finding to be dropped —
    error path returns refuted=False so the candidate survives."""
    client = _StubClient(failed=True)
    r = await verify_finding(
        client,
        engine="ai_sonnet", rule_id="ai/x/y", severity="HIGH",
        file_path="x.java", line_number=1, cwe_id="CWE-1",
        message="?", code="", service_context="",
    )
    assert r.refuted is False
    assert "verifier-error" in r.reason
    assert r.confidence == "low"


@pytest.mark.asyncio
async def test_verify_handles_non_json_output_keeps_finding() -> None:
    """Malformed LLM response → keep finding (better safe than sorry)."""
    client = _StubClient(response_text="not json at all")
    r = await verify_finding(
        client,
        engine="ai_sonnet", rule_id="ai/x/y", severity="HIGH",
        file_path="x.java", line_number=1, cwe_id="CWE-1",
        message="?", code="", service_context="",
    )
    assert r.refuted is False
    assert "non-json-output" in r.reason


@pytest.mark.asyncio
async def test_verify_prompt_includes_all_context_pieces() -> None:
    """User prompt must thread finding + code + service context through
    to the LLM so it can do a real refutation analysis."""
    client = _StubClient(
        '{"refuted": false, "reason": "ok", "confidence": "low"}'
    )
    await verify_finding(
        client,
        engine="ai_sonnet",
        rule_id="ai/owasp_api01_bola/tenant-from-body",
        severity="HIGH",
        file_path="TenantController.java",
        line_number=42,
        cwe_id="CWE-639",
        message="tenantId from request body, no ownership check",
        code="@PostMapping(\"/tenant\") void create(@RequestBody Tenant t) {...}",
        service_context="Deployment: single-admin, no multi-tenant attacks",
    )
    user_prompt = client.calls[0][1]
    # All key context elements must be present in the user prompt
    assert "ai/owasp_api01_bola/tenant-from-body" in user_prompt
    assert "TenantController.java" in user_prompt
    assert "42" in user_prompt
    assert "CWE-639" in user_prompt
    assert "tenantId from request body" in user_prompt
    assert "@PostMapping" in user_prompt
    assert "single-admin" in user_prompt


# ── Static check: the prompt template ─────────────────────────────────


def test_system_prompt_biases_toward_refutation() -> None:
    """The prompt must explicitly encode the bias — otherwise a 'verify'
    LLM call would just confirm whatever the detector said."""
    assert "REFUTE" in VERIFIER_SYSTEM_PROMPT
    assert "Default toward refutation" in VERIFIER_SYSTEM_PROMPT


def test_system_prompt_enumerates_refutation_categories() -> None:
    """5 named refutation buckets so the LLM has a concrete checklist
    rather than just a vibe."""
    for marker in (
        "Server-side field overwrite",
        "Framework-level guard",
        "Deployment-context exclusion",
        "Reachability gone",
        "Theoretical without exploit chain",
    ):
        assert marker in VERIFIER_SYSTEM_PROMPT


def test_system_prompt_specifies_json_output_format() -> None:
    """LLM must know the structured output format — JSON with refuted
    + reason + confidence."""
    assert '"refuted"' in VERIFIER_SYSTEM_PROMPT
    assert '"reason"' in VERIFIER_SYSTEM_PROMPT
    assert '"confidence"' in VERIFIER_SYSTEM_PROMPT
