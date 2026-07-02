"""Tests for parse_json_response — tolerant JSON extraction from LLM output.

Task #171 fix: the per-category methodology block in the system prompt
makes Claude wrap output in ```json … ``` fences, sometimes without
closing fence. Lost findings should now be recovered.
"""
from __future__ import annotations

from app.services.engines.ai.client import parse_json_response


def test_bare_json_object() -> None:
    assert parse_json_response('{"findings": []}') == {"findings": []}


def test_fenced_json_block_with_language_tag() -> None:
    raw = '```json\n{"findings": [{"rule_id": "x"}]}\n```'
    assert parse_json_response(raw) == {
        "findings": [{"rule_id": "x"}],
    }


def test_fenced_json_block_without_language_tag() -> None:
    raw = '```\n{"findings": [1, 2, 3]}\n```'
    assert parse_json_response(raw) == {"findings": [1, 2, 3]}


def test_opening_fence_without_closing() -> None:
    """Observed on i18n endpoints when Claude truncates or forgets
    the closing fence. Must still recover the JSON."""
    raw = '```json\n{"findings": [{"a": 1}]}'
    assert parse_json_response(raw) == {"findings": [{"a": 1}]}


def test_preamble_text_before_json() -> None:
    raw = (
        "Here are the findings for this interface:\n"
        '{"findings": [{"rule_id": "ai/owasp_api02_broken_authentication/x"}]}'
    )
    assert parse_json_response(raw) == {
        "findings": [{"rule_id": "ai/owasp_api02_broken_authentication/x"}],
    }


def test_preamble_then_fenced_block() -> None:
    raw = (
        "I analyzed the code and found these issues:\n"
        '```json\n{"findings": [{"severity": "HIGH"}]}\n```'
    )
    assert parse_json_response(raw) == {
        "findings": [{"severity": "HIGH"}],
    }


def test_returns_none_on_empty_input() -> None:
    assert parse_json_response("") is None
    assert parse_json_response("   ") is None


def test_returns_none_on_unparseable_garbage() -> None:
    assert parse_json_response("totally not json {[") is None


def test_nested_json_inside_text() -> None:
    """Outermost { ... } must be detected — `rfind('}')` covers nested."""
    raw = 'See below.\n{"a": {"b": [1, 2, 3]}, "c": "ok"}\nthat is all'
    assert parse_json_response(raw) == {
        "a": {"b": [1, 2, 3]},
        "c": "ok",
    }


def test_handles_default_inner_secret_observed_case() -> None:
    """The real warning from 2026-06-18 scan logs: AI returned a
    fenced JSON with a finding about TapConnectorController. The OLD
    parser would have returned None here (regex didn't match — log
    was truncated at 200 chars, real response was longer). The new
    parser must extract it."""
    raw = (
        '```json\n'
        '{"findings": [\n'
        '  {\n'
        '    "rule_id": "ai/owasp_api02_broken_authentication/default-inner-secret-credential",\n'
        '    "severity": "HIGH",\n'
        '    "line_number": 25,\n'
        '    "message": "All four endpoints rely on default inner-secret"\n'
        '  }\n'
        ']}\n'
        '```'
    )
    parsed = parse_json_response(raw)
    assert parsed is not None
    assert parsed["findings"][0]["severity"] == "HIGH"
    assert "default-inner-secret" in parsed["findings"][0]["rule_id"]
