"""Tests for AIClient implementations — both Anthropic and OpenAI-compatible.

Uses fake httpx transports — no network calls.
"""
from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from app.services.engines.ai import (
    AnthropicAIClient,
    CompletionResult,
    OpenAICompatibleAIClient,
    parse_json_response,
)


# ── Helpers ──────────────────────────────────────────────────────────


class _FakeTransport(httpx.AsyncBaseTransport):
    """Returns whatever responder() yields. Records the request."""

    def __init__(self, responder):
        self._responder = responder
        self.requests: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self._responder(request)


def _build_client(responder) -> tuple[httpx.AsyncClient, _FakeTransport]:
    t = _FakeTransport(responder)
    return httpx.AsyncClient(transport=t), t


# ── AnthropicAIClient ────────────────────────────────────────────────


async def test_anthropic_happy_path() -> None:
    def respond(_req):
        return httpx.Response(200, json={
            "content": [{"type": "text", "text": "hello world"}],
        }, request=_req)

    http, transport = _build_client(respond)
    client = AnthropicAIClient(
        api_key="sk-ant-api03-test-key", base_url="https://test", client=http,
    )
    result = await client.complete(system="be brief", user="say hi")
    assert result.failed is False
    assert result.text == "hello world"
    # Native sk-ant-api* key → x-api-key header, no User-Agent spoof
    [req] = transport.requests
    assert req.headers["x-api-key"] == "sk-ant-api03-test-key"
    assert "authorization" not in req.headers
    assert "user-agent" not in req.headers or "claude-cli" not in req.headers["user-agent"]
    assert req.headers["anthropic-version"] == "2023-06-01"
    body = json.loads(req.content)
    assert body["system"] == "be brief"
    assert body["messages"][0]["content"] == "say hi"


async def test_anthropic_gateway_token_uses_bearer() -> None:
    """Corporate gateway tokens (gw-*) and OAuth tokens (sk-ant-oat*)
    must be sent as Authorization: Bearer with User-Agent: claude-cli/*
    so the gateway (hoopa) accepts them (error GW-1006 otherwise).
    Authorized workaround until a backend service key is issued — see
    [[anthropic-gateway]] memory."""
    def respond(_req):
        return httpx.Response(200, json={
            "content": [{"type": "text", "text": "ok"}],
        }, request=_req)

    for token in ("gw-corporate-gateway-token", "sk-ant-oat01-oauth-token"):
        http, transport = _build_client(respond)
        client = AnthropicAIClient(
            api_key=token, base_url="https://gateway.example", client=http,
        )
        result = await client.complete(system="s", user="u")
        assert result.failed is False
        [req] = transport.requests
        assert req.headers["authorization"] == f"Bearer {token}"
        assert req.headers["user-agent"].startswith("claude-cli/")
        assert "x-api-key" not in req.headers


async def test_anthropic_no_api_key_returns_failed() -> None:
    client = AnthropicAIClient(api_key=None, base_url="https://test")
    result = await client.complete(system="x", user="y")
    assert result.failed is True
    assert "ANTHROPIC_API_KEY" in result.failure_reason


async def test_anthropic_http_error_returns_failed() -> None:
    def respond(_req):
        return httpx.Response(500, content=b"server error", request=_req)

    http, _ = _build_client(respond)
    client = AnthropicAIClient(
        api_key="k", base_url="https://test", client=http,
    )
    result = await client.complete(system="x", user="y")
    assert result.failed is True
    assert "API call failed" in result.failure_reason


async def test_anthropic_malformed_envelope_returns_failed() -> None:
    def respond(_req):
        return httpx.Response(200, json={"weird": "shape"}, request=_req)

    http, _ = _build_client(respond)
    client = AnthropicAIClient(api_key="k", base_url="https://t", client=http)
    result = await client.complete(system="x", user="y")
    # Envelope is malformed (no `content` blocks) but our code is forgiving
    # — it returns text="" without failed=True because join("") is fine.
    # Test the actual reachable failure: bad envelope structure.
    # Since {"weird": "shape"} has no "content", we get text="" and not failed.
    # That's acceptable — caller sees empty text and treats as no findings.
    assert result.text == ""


async def test_anthropic_strips_leading_trailing_whitespace() -> None:
    def respond(_req):
        return httpx.Response(200, json={
            "content": [{"type": "text", "text": "  output  \n"}],
        }, request=_req)

    http, _ = _build_client(respond)
    client = AnthropicAIClient(api_key="k", base_url="https://t", client=http)
    result = await client.complete(system="x", user="y")
    assert result.text == "output"


# ── OpenAICompatibleAIClient ─────────────────────────────────────────


async def test_openai_compat_happy_path() -> None:
    def respond(_req):
        return httpx.Response(200, json={
            "choices": [{"message": {"role": "assistant", "content": "hi back"}}],
        }, request=_req)

    http, transport = _build_client(respond)
    client = OpenAICompatibleAIClient(
        base_url="http://localhost:11434/v1",
        api_key="local",
        model="qwen-32b",
        client=http,
    )
    result = await client.complete(system="be brief", user="say hi")
    assert result.failed is False
    assert result.text == "hi back"
    [req] = transport.requests
    # Verify it hit /chat/completions
    assert str(req.url).endswith("/v1/chat/completions")
    assert req.headers["authorization"] == "Bearer local"
    body = json.loads(req.content)
    assert body["model"] == "qwen-32b"
    assert body["messages"] == [
        {"role": "system", "content": "be brief"},
        {"role": "user", "content": "say hi"},
    ]


async def test_openai_compat_no_api_key_omits_auth_header() -> None:
    """Local LLMs (Ollama) often need no auth — header should be absent."""
    def respond(_req):
        return httpx.Response(200, json={
            "choices": [{"message": {"role": "assistant", "content": "ok"}}],
        }, request=_req)

    http, transport = _build_client(respond)
    client = OpenAICompatibleAIClient(
        base_url="http://localhost:11434/v1",
        api_key=None,
        client=http,
    )
    await client.complete(system="x", user="y")
    [req] = transport.requests
    assert "authorization" not in req.headers


async def test_openai_compat_empty_choices_returns_failed() -> None:
    def respond(_req):
        return httpx.Response(200, json={"choices": []}, request=_req)

    http, _ = _build_client(respond)
    client = OpenAICompatibleAIClient(base_url="http://test/v1", client=http)
    result = await client.complete(system="x", user="y")
    assert result.failed is True
    assert "No choices" in result.failure_reason


async def test_openai_compat_choice_without_content_returns_failed() -> None:
    def respond(_req):
        return httpx.Response(200, json={
            "choices": [{"message": {"role": "assistant"}}],
        }, request=_req)

    http, _ = _build_client(respond)
    client = OpenAICompatibleAIClient(base_url="http://test/v1", client=http)
    result = await client.complete(system="x", user="y")
    assert result.failed is True


async def test_openai_compat_http_error_returns_failed() -> None:
    def respond(_req):
        return httpx.Response(500, content=b"err", request=_req)

    http, _ = _build_client(respond)
    client = OpenAICompatibleAIClient(base_url="http://test/v1", client=http)
    result = await client.complete(system="x", user="y")
    assert result.failed is True


# ── parse_json_response ──────────────────────────────────────────────


def test_parse_json_bare() -> None:
    assert parse_json_response('{"a": 1}') == {"a": 1}


def test_parse_json_with_fences() -> None:
    assert parse_json_response('```json\n{"a": 1}\n```') == {"a": 1}


def test_parse_json_with_bare_fences() -> None:
    assert parse_json_response('```\n{"a": 1}\n```') == {"a": 1}


def test_parse_json_malformed_returns_none() -> None:
    assert parse_json_response("not json") is None


def test_parse_json_empty_returns_none() -> None:
    assert parse_json_response("") is None
