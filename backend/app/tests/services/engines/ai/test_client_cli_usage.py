"""claude_cli backend captures token usage from its JSON envelope (FEAT-009)."""
from __future__ import annotations

import json

import pytest

from app.services.engines.ai import client as client_mod
from app.services.engines.ai.client import ClaudeCliAIClient


class _FakeProc:
    def __init__(self, stdout: bytes) -> None:
        self.returncode = 0
        self._stdout = stdout
        self.pid = 12345

    async def communicate(self, input=None):
        return self._stdout, b""

    async def wait(self):
        return 0


async def test_claude_cli_extracts_usage(monkeypatch):
    envelope = {
        "is_error": False,
        "result": '{"findings": []}',
        "model": "claude-sonnet-4-6",
        "usage": {"input_tokens": 321, "output_tokens": 45},
    }
    stdout = json.dumps(envelope).encode("utf-8")

    async def fake_exec(*args, **kwargs):
        return _FakeProc(stdout)

    monkeypatch.setattr(
        client_mod.asyncio, "create_subprocess_exec", fake_exec,
    )

    c = ClaudeCliAIClient(model="claude-sonnet-4-6")
    res = await c.complete(system="s", user="u")
    assert res.failed is False
    assert res.text == '{"findings": []}'
    assert res.input_tokens == 321
    assert res.output_tokens == 45
    assert res.model == "claude-sonnet-4-6"


async def test_claude_cli_missing_usage_is_none(monkeypatch):
    envelope = {"is_error": False, "result": "ok"}
    stdout = json.dumps(envelope).encode("utf-8")

    async def fake_exec(*args, **kwargs):
        return _FakeProc(stdout)

    monkeypatch.setattr(
        client_mod.asyncio, "create_subprocess_exec", fake_exec,
    )

    c = ClaudeCliAIClient(model="m")
    res = await c.complete(system="s", user="u")
    assert res.text == "ok"
    assert res.input_tokens is None
    assert res.output_tokens is None
    # Falls back to the configured model when envelope omits it
    assert res.model == "m"


async def test_claude_cli_sums_cached_input_tokens(monkeypatch):
    """FEAT-023: the CLI splits input across input_tokens (uncached) +
    cache_creation + cache_read. Only reading input_tokens under-reports
    ~1000x; the client must sum all three for true prompt volume."""
    envelope = {
        "is_error": False,
        "result": "ok",
        "model": "claude-sonnet-4-6",
        "usage": {
            "input_tokens": 2,
            "cache_creation_input_tokens": 1480,
            "cache_read_input_tokens": 300,
            "output_tokens": 45,
        },
    }
    stdout = json.dumps(envelope).encode("utf-8")

    async def fake_exec(*args, **kwargs):
        return _FakeProc(stdout)

    monkeypatch.setattr(
        client_mod.asyncio, "create_subprocess_exec", fake_exec,
    )

    c = ClaudeCliAIClient(model="claude-sonnet-4-6")
    res = await c.complete(system="s", user="u")
    assert res.input_tokens == 2 + 1480 + 300      # not just 2
    assert res.output_tokens == 45
