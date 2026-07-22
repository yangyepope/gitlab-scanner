"""Tests for the AI classifier — rule-based prefilter, response parsing,
composite, and the batch helper. The Anthropic API call is exercised
through a fake httpx response so no network is touched.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass

import httpx
import pytest

from app.services.knowledge.classifier import (
    PROMPT_VERSION,
    AIClientClassifier,
    AnthropicClassifier,
    ClassificationResult,
    CompositeClassifier,
    RuleBasedPrefilter,
    classify_candidates,
)
from app.services.knowledge.discovery import MdCandidate


def _cand(path: str, content: str = "body") -> MdCandidate:
    return MdCandidate(
        doc_path=path,
        content=content,
        content_hash="h" * 64,
    )


# ── Rule-based prefilter ─────────────────────────────────────────────


@pytest.mark.parametrize(
    "path,expected",
    [
        ("LICENSE", "skip"),
        ("LICENSE.md", "skip"),
        ("docs/LICENSE.md", "skip"),
        ("CHANGELOG.md", "skip"),
        ("CONTRIBUTING.md", "skip"),
        ("CODE_OF_CONDUCT.md", "skip"),
        (".github/ISSUE_TEMPLATE.md", "skip"),
        ("SECURITY.md", "ai_context"),
        ("docs/ops/runbook.md", "ops_doc"),
        ("docs/runbook/deploy.md", "ops_doc"),
    ],
)
def test_prefilter_known_patterns(path: str, expected: str) -> None:
    result = RuleBasedPrefilter().classify(_cand(path))
    assert result is not None, f"prefilter should have matched {path}"
    assert result.category == expected
    assert result.prompt_version == PROMPT_VERSION


def test_prefilter_returns_none_for_unknown() -> None:
    # README and random business docs should fall through to LLM
    assert RuleBasedPrefilter().classify(_cand("README.md")) is None
    assert RuleBasedPrefilter().classify(_cand("docs/architecture.md")) is None
    assert RuleBasedPrefilter().classify(_cand("notes.md")) is None


# ── Anthropic response parsing ───────────────────────────────────────


def _make_response(text: str, status: int = 200) -> httpx.Response:
    return httpx.Response(
        status_code=status,
        json={"content": [{"type": "text", "text": text}]},
        request=httpx.Request("POST", "https://test/v1/messages"),
    )


class _FakeTransport(httpx.AsyncBaseTransport):
    """An httpx transport that returns whatever the test wired up."""

    def __init__(self, responder):
        self._responder = responder
        self.calls: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        return self._responder(request)


def _client_with(responder) -> tuple[httpx.AsyncClient, _FakeTransport]:
    transport = _FakeTransport(responder)
    client = httpx.AsyncClient(transport=transport)
    return client, transport


async def test_anthropic_classifier_ai_context_response() -> None:
    def respond(_req):
        return _make_response(
            json.dumps({"category": "ai_context", "reason": "Business domain doc"})
        )

    client, transport = _client_with(respond)
    classifier = AnthropicClassifier(
        api_key="test-key", base_url="https://test", client=client
    )

    result = await classifier.classify(_cand("docs/domain.md"))

    assert result.category == "ai_context"
    assert result.reason == "Business domain doc"
    assert result.failed is False
    assert result.prompt_version == PROMPT_VERSION
    assert len(transport.calls) == 1


async def test_anthropic_classifier_strips_code_fences() -> None:
    """Model sometimes wraps JSON in ```json fences even when told not to."""
    def respond(_req):
        return _make_response(
            '```json\n{"category": "skip", "reason": "changelog"}\n```'
        )

    client, _ = _client_with(respond)
    classifier = AnthropicClassifier(
        api_key="test-key", base_url="https://test", client=client
    )

    result = await classifier.classify(_cand("CHANGELOG.md"))
    assert result.category == "skip"
    assert result.failed is False


async def test_anthropic_classifier_invalid_category_fails_safely() -> None:
    def respond(_req):
        return _make_response(json.dumps({"category": "garbage", "reason": "x"}))

    client, _ = _client_with(respond)
    classifier = AnthropicClassifier(
        api_key="test-key", base_url="https://test", client=client
    )

    result = await classifier.classify(_cand("doc.md"))
    assert result.category == "skip"
    assert result.failed is True


async def test_anthropic_classifier_non_json_fails_safely() -> None:
    def respond(_req):
        return _make_response("sure, this is ai_context!")

    client, _ = _client_with(respond)
    classifier = AnthropicClassifier(
        api_key="test-key", base_url="https://test", client=client
    )

    result = await classifier.classify(_cand("doc.md"))
    assert result.category == "skip"
    assert result.failed is True


async def test_anthropic_classifier_http_error_fails_safely() -> None:
    def respond(_req):
        return httpx.Response(
            status_code=500,
            request=httpx.Request("POST", "https://test/v1/messages"),
            content=b"server error",
        )

    client, _ = _client_with(respond)
    classifier = AnthropicClassifier(
        api_key="test-key", base_url="https://test", client=client
    )

    result = await classifier.classify(_cand("doc.md"))
    assert result.category == "skip"
    assert result.failed is True


async def test_anthropic_classifier_no_api_key_skips() -> None:
    classifier = AnthropicClassifier(api_key=None, base_url="https://test")
    result = await classifier.classify(_cand("doc.md"))
    assert result.category == "skip"
    assert result.failed is True
    assert "key" in result.reason.lower()


# ── Composite ───────────────────────────────────────────────────────


@dataclass
class _StubLLM:
    """Records calls and returns a pre-baked decision."""

    decision: ClassificationResult
    calls: list[MdCandidate] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        self.calls = []

    async def classify(self, candidate: MdCandidate) -> ClassificationResult:
        self.calls.append(candidate)
        return self.decision


async def test_composite_prefilter_hits_skip_llm() -> None:
    stub = _StubLLM(decision=ClassificationResult(
        category="ai_context", reason="x", prompt_version=PROMPT_VERSION,
    ))
    composite = CompositeClassifier(llm=stub)

    result = await composite.classify(_cand("LICENSE.md"))
    assert result.category == "skip"        # prefilter hit
    assert stub.calls == []                 # LLM not called


async def test_composite_falls_back_to_llm() -> None:
    stub = _StubLLM(decision=ClassificationResult(
        category="ai_context", reason="domain", prompt_version=PROMPT_VERSION,
    ))
    composite = CompositeClassifier(llm=stub)

    result = await composite.classify(_cand("docs/domain.md"))
    assert result.category == "ai_context"
    assert len(stub.calls) == 1


# ── classify_candidates (batch + filter) ─────────────────────────────


async def test_classify_candidates_keeps_non_skip_with_classification() -> None:
    """FEAT-018: the batch helper drops only `skip`; ai_context AND user_doc
    are kept, each carrying its `classification` (visibility). AI-feeding is
    decided later by classification, not here."""
    candidates = [
        _cand("LICENSE.md"),                  # prefilter → skip (dropped)
        _cand("CHANGELOG.md"),                # prefilter → skip (dropped)
        _cand("docs/domain.md", "biz stuff"),  # LLM → ai_context (kept)
        _cand("docs/howto.md"),                # LLM → user_doc (kept)
    ]

    class _RoutingLLM:
        async def classify(self, c: MdCandidate) -> ClassificationResult:
            if "domain" in c.doc_path:
                return ClassificationResult(
                    category="ai_context", reason="domain stuff",
                    prompt_version=PROMPT_VERSION,
                )
            return ClassificationResult(
                category="user_doc", reason="ui guide",
                prompt_version=PROMPT_VERSION,
            )

    docs = await classify_candidates(
        candidates,
        classifier=CompositeClassifier(llm=_RoutingLLM()),
        concurrency=2,
    )

    by_path = {d.doc_path: d for d in docs}
    # skip docs dropped; the two classified docs kept.
    assert set(by_path) == {"docs/domain.md", "docs/howto.md"}
    assert by_path["docs/domain.md"].classification == "ai_context"
    assert by_path["docs/domain.md"].source == "ai_detected"
    assert by_path["docs/domain.md"].classification_reason == "domain stuff"
    assert by_path["docs/howto.md"].classification == "user_doc"
    assert by_path["docs/howto.md"].classifier_prompt_version == PROMPT_VERSION


async def test_classify_candidates_empty() -> None:
    assert await classify_candidates([]) == []


async def test_classify_candidates_concurrency_cap_respected() -> None:
    """At most N classifications in flight at once."""
    in_flight = 0
    peak = 0
    cap = 3
    lock = asyncio.Lock()

    class _SlowLLM:
        async def classify(self, c: MdCandidate) -> ClassificationResult:
            nonlocal in_flight, peak
            async with lock:
                in_flight += 1
                peak = max(peak, in_flight)
            await asyncio.sleep(0.02)
            async with lock:
                in_flight -= 1
            return ClassificationResult(
                category="ai_context", reason="x",
                prompt_version=PROMPT_VERSION,
            )

    cands = [_cand(f"doc{i}.md") for i in range(10)]
    docs = await classify_candidates(
        cands,
        classifier=CompositeClassifier(llm=_SlowLLM()),
        concurrency=cap,
    )

    assert len(docs) == 10
    assert peak <= cap, f"concurrency exceeded: peak={peak}"


# ── AIClientClassifier tests (走 AIClient 抽象路径) ──────────────────────


from dataclasses import dataclass as _dataclass

@_dataclass
class _StubAIClient:
    """Minimal AIClient stub for AIClientClassifier tests."""
    response_text: str = ""
    configured: bool = True
    failed: bool = False
    failure_reason: str | None = None
    calls: list[tuple[str, str]] = None
    def __post_init__(self):
        if self.calls is None:
            self.calls = []
    def is_configured(self) -> bool:
        return self.configured
    async def complete(self, *, system: str, user: str, model: str | None = None):
        from app.services.engines.ai.client import CompletionResult
        self.calls.append((system, user))
        return CompletionResult(
            text=self.response_text, failed=self.failed,
            failure_reason=self.failure_reason,
        )


async def test_ai_client_classifier_happy_path() -> None:
    stub = _StubAIClient(
        response_text='{"category": "ai_context", "reason": "Business domain doc"}',
    )
    classifier = AIClientClassifier(client=stub)
    result = await classifier.classify(_cand("docs/domain.md"))
    assert result.category == "ai_context"
    assert result.reason == "Business domain doc"
    assert result.failed is False
    assert len(stub.calls) == 1


async def test_ai_client_classifier_strips_fences() -> None:
    stub = _StubAIClient(
        response_text='```json\n{"category": "skip", "reason": "changelog"}\n```',
    )
    classifier = AIClientClassifier(client=stub)
    result = await classifier.classify(_cand("CHANGELOG.md"))
    assert result.category == "skip"
    assert result.failed is False


async def test_ai_client_classifier_not_configured_skips() -> None:
    stub = _StubAIClient(configured=False)
    classifier = AIClientClassifier(client=stub)
    result = await classifier.classify(_cand("doc.md"))
    assert result.category == "skip"
    assert result.failed is True
    assert len(stub.calls) == 0   # short-circuit before LLM call


async def test_ai_client_classifier_llm_failure_skips() -> None:
    stub = _StubAIClient(failed=True, failure_reason="claude CLI rc=1: 429")
    classifier = AIClientClassifier(client=stub)
    result = await classifier.classify(_cand("doc.md"))
    assert result.category == "skip"
    assert result.failed is True
    assert "claude CLI rc=1" in result.reason


async def test_ai_client_classifier_invalid_category_skips() -> None:
    stub = _StubAIClient(response_text='{"category": "garbage", "reason": "x"}')
    classifier = AIClientClassifier(client=stub)
    result = await classifier.classify(_cand("doc.md"))
    assert result.category == "skip"
    assert result.failed is True


async def test_composite_default_uses_ai_client_classifier() -> None:
    """Regression: CompositeClassifier() default LLM should be
    AIClientClassifier (走 gateway-friendly path), not legacy AnthropicClassifier."""
    cc = CompositeClassifier()
    assert isinstance(cc._llm, AIClientClassifier)
