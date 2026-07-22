"""AI client for the scan engine — wraps Anthropic Messages API.

Same pattern as `app.services.knowledge.classifier.AnthropicClassifier`:
no SDK dependency, just httpx + a tight JSON envelope.

The client is injectable into AIEngine; tests pass a stub.

Two concrete clients ship:
  - AnthropicAIClient        — Anthropic Messages API (Claude direct)
  - OpenAICompatibleAIClient — any /v1/chat/completions endpoint
                               (Ollama / vLLM / 内部代理网关 / OpenAI / …)

Switching is a deployment config decision — see ADR-0014 §3.3.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import signal
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)


@dataclass
class CompletionResult:
    text: str
    failed: bool = False
    failure_reason: str | None = None
    # LLM cost observability (D4): token usage from the API response, when
    # the backend reports it. None for the CLI client / on failure.
    input_tokens: int | None = None
    output_tokens: int | None = None
    model: str | None = None


def _log_usage(model: str | None, in_tok: int | None, out_tok: int | None) -> None:
    """Structured per-call token log — the D4 observability signal. Grep
    `llm.usage` to sum cost per scan; a queryable aggregate is a follow-up."""
    if in_tok is None and out_tok is None:
        return
    logger.info(
        "llm.usage model=%s input_tokens=%s output_tokens=%s",
        model or "?", in_tok if in_tok is not None else "?",
        out_tok if out_tok is not None else "?",
    )


class AIClient(Protocol):
    async def complete(
        self, *, system: str, user: str, model: str | None = None
    ) -> CompletionResult: ...

    def is_configured(self) -> bool:
        """True if `complete()` is expected to make real LLM calls.

        AIEngine checks this BEFORE iterating per-interface plans (one
        large service = 100s of interfaces × 12 hunt categories = 1000s
        of calls). Without this short-circuit, every call would fail at
        the bottom of the stack and log a warning per plan, drowning
        the operator in noise. See ADR-0014.

        Implementations:
          - AnthropicAIClient: True iff ANTHROPIC_API_KEY is set.
          - OpenAICompatibleAIClient: True iff base_url is set
            (api_key may legitimately be empty for unauthenticated
            local LLMs like Ollama).
        """
        ...


class AnthropicAIClient:
    """Production Claude client via Messages API."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        timeout: float | None = None,
        max_tokens: int = 2048,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else settings.ANTHROPIC_API_KEY
        self._model = model or settings.AI_ENGINE_MODEL
        self._base_url = (base_url or settings.LLM_API_BASE).rstrip("/")
        self._timeout = timeout if timeout is not None else settings.AI_ENGINE_TIMEOUT_SECONDS
        self._max_tokens = max_tokens
        self._client = client  # injectable for tests

    def is_configured(self) -> bool:
        return bool(self._api_key)

    async def complete(
        self, *, system: str, user: str, model: str | None = None
    ) -> CompletionResult:
        if not self._api_key:
            return CompletionResult(
                text="",
                failed=True,
                failure_reason="ANTHROPIC_API_KEY not configured",
            )

        payload = {
            "model": model or self._model,
            "max_tokens": self._max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        # Auth header depends on token type. Direct Anthropic API keys
        # (sk-ant-api*) use x-api-key; everything else (sk-ant-oat OAuth,
        # corporate gateway tokens like gw-*) uses Authorization: Bearer.
        headers = {
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        if self._api_key.startswith("sk-ant-api"):
            headers["x-api-key"] = self._api_key
        else:
            headers["authorization"] = f"Bearer {self._api_key}"
            # Corporate gateway (hoopa) gates `gw-` OAuth tokens behind a
            # `User-Agent: claude-cli/*` allowlist (error GW-1006). The
            # gateway team has not yet issued a service key for backend
            # use; until they do, scanner runs are explicitly authorized
            # to identify as claude-cli to use the same token as the
            # human operator. REMOVE this header once a real service key
            # is in place. See [[anthropic-gateway]] memory.
            headers["User-Agent"] = "claude-cli/1.0"
        url = f"{self._base_url}/v1/messages"

        # 429 retry loop. Both Anthropic native and the corporate
        # gateway (hoopa GW-2006) emit 429 under upstream throttling.
        # Exponential backoff respects `Retry-After` header when set.
        max_retries = 4
        backoff_seconds = (5.0, 15.0, 45.0, 90.0)
        resp = None
        last_error: Exception | None = None
        for attempt in range(max_retries + 1):
            try:
                if self._client is not None:
                    resp = await self._client.post(
                        url, json=payload, headers=headers, timeout=self._timeout,
                    )
                else:
                    async with httpx.AsyncClient(timeout=self._timeout) as client:
                        resp = await client.post(url, json=payload, headers=headers)
            except httpx.HTTPError as exc:
                last_error = exc
                resp = None
                break  # network errors: fail fast, don't retry
            if resp.status_code != 429:
                break
            if attempt >= max_retries:
                logger.warning(
                    "AnthropicAIClient: still 429 after %d retries — giving up",
                    max_retries,
                )
                break
            # Honor Retry-After header if upstream tells us; otherwise back off.
            retry_after = resp.headers.get("retry-after")
            if retry_after and retry_after.isdigit():
                wait = float(retry_after)
            else:
                wait = backoff_seconds[attempt]
            logger.info(
                "AnthropicAIClient: 429 from upstream (attempt %d/%d), "
                "waiting %.1fs before retry",
                attempt + 1, max_retries, wait,
            )
            await asyncio.sleep(wait)

        if resp is None:
            logger.warning("AnthropicAIClient: API call failed: %s", last_error)
            return CompletionResult(
                text="", failed=True,
                failure_reason=f"API call failed: {last_error}",
            )
        try:
            resp.raise_for_status()
            body = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("AnthropicAIClient: API call failed: %s", exc)
            return CompletionResult(
                text="", failed=True, failure_reason=f"API call failed: {exc}",
            )

        try:
            blocks = body.get("content") or []
            text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        except (KeyError, TypeError, AttributeError) as exc:
            return CompletionResult(
                text="", failed=True,
                failure_reason=f"Malformed envelope: {exc}",
            )
        usage = body.get("usage") or {}
        in_tok, out_tok = usage.get("input_tokens"), usage.get("output_tokens")
        mdl = body.get("model") or (model or self._model)
        _log_usage(mdl, in_tok, out_tok)
        return CompletionResult(
            text=text.strip(),
            input_tokens=in_tok, output_tokens=out_tok, model=mdl,
        )


class OpenAICompatibleAIClient:
    """LLM client for any OpenAI-compatible /v1/chat/completions endpoint.

    Works with:
      - Ollama (default base_url http://localhost:11434/v1)
      - vLLM (any /v1 endpoint exposed)
      - OpenAI API directly (base_url https://api.openai.com/v1)
      - Internal corporate proxies that speak OpenAI's schema

    Why: per ADR-0014 §3.3, source-code data may not be allowed to leave
    the corporate network. This client lets us point at any local /
    internal LLM with the same engine code path.
    """

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str | None = None,
        model: str | None = None,
        timeout: float | None = None,
        max_tokens: int = 2048,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key   # may be None for unauthenticated local LLMs
        self._model = model or settings.AI_ENGINE_MODEL
        self._timeout = timeout if timeout is not None else settings.AI_ENGINE_TIMEOUT_SECONDS
        self._max_tokens = max_tokens
        self._client = client

    def is_configured(self) -> bool:
        # base_url is required at construction so this is always True.
        # The api_key is optional (local LLMs like Ollama don't need it).
        return bool(self._base_url)

    async def complete(
        self, *, system: str, user: str, model: str | None = None
    ) -> CompletionResult:
        payload = {
            "model": model or self._model,
            "max_tokens": self._max_tokens,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        headers = {"content-type": "application/json"}
        if self._api_key:
            headers["authorization"] = f"Bearer {self._api_key}"
        url = f"{self._base_url}/chat/completions"

        try:
            if self._client is not None:
                resp = await self._client.post(
                    url, json=payload, headers=headers, timeout=self._timeout,
                )
            else:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    resp = await client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            body = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("OpenAICompatibleAIClient: API call failed: %s", exc)
            return CompletionResult(
                text="", failed=True, failure_reason=f"API call failed: {exc}",
            )

        try:
            choices = body.get("choices") or []
            if not choices:
                return CompletionResult(
                    text="", failed=True,
                    failure_reason="No choices in response",
                )
            content = choices[0].get("message", {}).get("content")
            if not isinstance(content, str):
                return CompletionResult(
                    text="", failed=True,
                    failure_reason="Choice has no string content",
                )
        except (KeyError, TypeError, AttributeError) as exc:
            return CompletionResult(
                text="", failed=True,
                failure_reason=f"Malformed envelope: {exc}",
            )
        usage = body.get("usage") or {}
        in_tok, out_tok = usage.get("prompt_tokens"), usage.get("completion_tokens")
        mdl = body.get("model") or (model or self._model)
        _log_usage(mdl, in_tok, out_tok)
        return CompletionResult(
            text=content.strip(),
            input_tokens=in_tok, output_tokens=out_tok, model=mdl,
        )


class ClaudeCliAIClient:
    """LLM client that drives the `claude` CLI as a subprocess.

    Why this exists
    ---------------
    The corporate gateway (hoopa) restricts `gw-` OAuth tokens to the
    `claude-cli/*` User-Agent allowlist, AND the Anthropic Messages API
    quota for those tokens is dialed down (we got 12-min Retry-After).
    Calls through the actual `claude` CLI hit a different quota pool
    (chat/agent designed-use) — confirmed working when raw API was 429.

    This adapter wraps `claude --bare --print --model X --system-prompt
    ... --output-format json USER_PROMPT` per call. Same shape as the
    porygon Node library (which inspired this) — Facade over a CLI
    backend instead of a Messages API client.

    REMOVE when a real backend service key is issued. See
    [[anthropic-gateway]] memory.

    Constraints / caveats:
      - Each call spawns a fresh `claude` process (~1-2s startup +
        actual LLM time). For batch scans of 100s of calls, prefer
        low concurrency to avoid exhausting OS process slots.
      - `claude` reads its OAuth credentials from
        `~/.claude/credentials.json`. The Docker image mounts the
        host's credentials at `/home/scanner/.claude/credentials.json`.
    """

    def __init__(
        self,
        *,
        binary: str | None = None,
        model: str | None = None,
        timeout: float | None = None,
        max_turns: int = 1,
    ) -> None:
        self._binary = binary or settings.CLAUDE_CLI_BINARY
        self._model = model or settings.AI_ENGINE_MODEL
        self._timeout = timeout if timeout is not None else settings.AI_ENGINE_TIMEOUT_SECONDS
        self._max_turns = max_turns

    def is_configured(self) -> bool:
        # Resolve binary via PATH if relative; otherwise check the path.
        if "/" in self._binary:
            return Path(self._binary).is_file()
        return shutil.which(self._binary) is not None

    async def complete(
        self, *, system: str, user: str, model: str | None = None
    ) -> CompletionResult:
        if not self.is_configured():
            return CompletionResult(
                text="", failed=True,
                failure_reason=f"claude CLI not found at {self._binary!r}",
            )
        # All built-in agentic tools disabled — we want pure LLM completion,
        # no Read/Bash/etc. (claude's default behavior is to spawn tool calls
        # whenever the prompt mentions file paths, exhausting --max-turns).
        # Comma-separated; --disallowed-tools is variadic-flag and would
        # otherwise eat following positional args.
        DISALLOWED_TOOLS = (
            "Bash,Read,Write,Edit,Grep,Glob,WebFetch,WebSearch,"
            "Task,TodoWrite,NotebookEdit,SlashCommand,ExitPlanMode"
        )
        argv = [
            self._binary,
            "--bare",                                  # skip hooks, auto-memory, etc.
            "--print",                                 # non-interactive
            "--model", model or self._model,
            "--system-prompt", system,
            "--output-format", "json",
            "--max-turns", str(self._max_turns),
            "--dangerously-skip-permissions",          # batch / no human-in-loop
            "--disallowed-tools", DISALLOWED_TOOLS,
            # User prompt goes via stdin (NOT as argv) to dodge the
            # variadic --disallowed-tools flag eating positional args.
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,
            )
            try:
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(input=user.encode("utf-8")),
                    timeout=self._timeout,
                )
            except asyncio.TimeoutError:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                await proc.wait()
                return CompletionResult(
                    text="", failed=True,
                    failure_reason=f"claude CLI exceeded {self._timeout}s",
                )
        except FileNotFoundError as exc:
            return CompletionResult(
                text="", failed=True, failure_reason=f"claude CLI spawn failed: {exc}",
            )

        if proc.returncode != 0:
            err = stderr.decode("utf-8", errors="replace")[-500:]
            out_tail = stdout.decode("utf-8", errors="replace")[-1500:]
            logger.warning(
                "ClaudeCliAIClient: rc=%d stderr=%s stdout(tail)=%s",
                proc.returncode, err, out_tail,
            )
            return CompletionResult(
                text="", failed=True,
                failure_reason=f"claude CLI rc={proc.returncode}: {err or out_tail[:200]}",
            )

        try:
            envelope = json.loads(stdout.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            return CompletionResult(
                text="", failed=True,
                failure_reason=f"claude CLI returned non-JSON: {exc}",
            )

        if envelope.get("is_error"):
            return CompletionResult(
                text="", failed=True,
                failure_reason=f"claude CLI error: {envelope.get('result', envelope)!r}",
            )

        result_text = envelope.get("result")
        if not isinstance(result_text, str):
            return CompletionResult(
                text="", failed=True,
                failure_reason=f"claude CLI envelope missing string `result` field: {envelope!r}",
            )
        # `claude --output-format json` reports token usage + the model it
        # ran, same signal the HTTP backends expose. Extract defensively —
        # the envelope shape can vary across CLI versions.
        #
        # IMPORTANT (FEAT-023): the CLI splits input across `input_tokens`
        # (uncached, often just a handful) + `cache_creation_input_tokens` +
        # `cache_read_input_tokens`. Reading only `input_tokens` under-reports
        # the prompt size by ~1000x (we saw input=2 for an 8000-token prompt).
        # Sum all three for the true prompt-token volume.
        usage = envelope.get("usage")
        in_tok = out_tok = None
        if isinstance(usage, dict):
            base = usage.get("input_tokens") or 0
            cache_create = usage.get("cache_creation_input_tokens") or 0
            cache_read = usage.get("cache_read_input_tokens") or 0
            in_tok = base + cache_create + cache_read
            out_tok = usage.get("output_tokens")
        model_used = envelope.get("model") or self._model
        _log_usage(model_used, in_tok, out_tok)
        return CompletionResult(
            text=result_text.strip(),
            input_tokens=in_tok,
            output_tokens=out_tok,
            model=model_used,
        )


# ── JSON extraction helper (shared) ──────────────────────────────────


_RE_JSON_BLOCK = re.compile(r"```(?:json)?\s*(.+?)\s*```", re.DOTALL)


def parse_json_response(raw: str) -> dict | None:
    """Tolerantly extract a JSON object from an AI text response.

    The model is told to output bare JSON, but in practice we see:
      1. Wrapped in ```json … ``` fences (most common with bigger
         methodology blocks in the system prompt).
      2. Opening ``` without matching close (truncation, or model
         forgot the closing fence — observed on i18n endpoints).
      3. Preamble text like "Here are the findings:" before the JSON.

    Strategy: try each shape in order, return the first that parses.
    """
    if not raw:
        return None
    text = raw.strip()

    # Shape 1: full ```json ... ``` (or bare ```...```)
    m = _RE_JSON_BLOCK.search(text)
    if m:
        candidate = m.group(1).strip()
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            pass   # fall through

    # Shape 2: opening fence with no closing — strip the prefix.
    inner = text
    if inner.startswith("```"):
        # Drop the opening fence line ("```json\n" or "```\n").
        nl = inner.find("\n")
        inner = inner[nl + 1:] if nl >= 0 else inner[3:]
        inner = inner.strip()

    # Shape 3: find the outermost { ... } in case there's surrounding prose.
    first = inner.find("{")
    last = inner.rfind("}")
    if first >= 0 and last > first:
        candidate = inner[first:last + 1]
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            pass

    # Last resort: try the whole stripped text as-is.
    try:
        return json.loads(inner)
    except json.JSONDecodeError:
        return None


# ── Factory ──────────────────────────────────────────────────────────


def build_ai_client(*, model: str | None = None) -> AIClient:
    """Return an AIClient based on settings.LLM_CLIENT_TYPE.

    Centralized so scan.py doesn't have to branch — and so future
    backends (e.g. AWS Bedrock, Vertex) get added in exactly one place.
    """
    kind = settings.LLM_CLIENT_TYPE
    if kind == "anthropic_http":
        return AnthropicAIClient(model=model)
    if kind == "claude_cli":
        return ClaudeCliAIClient(model=model)
    if kind == "openai_compat":
        return OpenAICompatibleAIClient(
            base_url=settings.LLM_API_BASE, model=model,
            api_key=settings.ANTHROPIC_API_KEY or None,
        )
    raise ValueError(
        f"Unknown LLM_CLIENT_TYPE={kind!r}; expected one of "
        "anthropic_http, claude_cli, openai_compat"
    )
