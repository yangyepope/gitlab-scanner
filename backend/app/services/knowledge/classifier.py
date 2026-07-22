"""AI classifier for non-convention .md files — ADR-0011 G3.

Purpose: when a service has markdown files outside the strong-convention
locations (CLAUDE.md, docs/ai/**/*.md), classify them via cheap LLM so
business-context docs get ingested even when devs didn't follow the
convention exactly.

Categories (closed enum):
  - ai_context: business / domain / security / false-positive notes → ingest
  - user_doc:   end-user-facing docs (UI, FAQ)                       → skip
  - ops_doc:    deployment, runbooks, build commands                  → skip
  - skip:       changelog, license, contributing, mostly empty        → skip

Layers:
  - RuleBasedPrefilter      — name-pattern shortcuts, no AI call
  - AnthropicClassifier     — Claude Haiku via httpx (no SDK dep)
  - CompositeClassifier     — prefilter → LLM fallback (the production one)

Failure semantics (ADR-0011 G3): timeout / HTTP error / non-JSON response
all map to `category="skip", failed=True`. The discovery result records
the failure so it can be audited and re-run later.

Prompt version: bumped via PROMPT_VERSION constant. Cached classifications
with an older version are re-run when the discovery sees the same file
content but a newer prompt — see ADR-0011 G3.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass
from typing import Literal, Protocol

import httpx

from app.core.config import settings

from .discovery import DiscoveredDoc, MdCandidate

logger = logging.getLogger(__name__)

# Bump this when the prompt below is materially changed. Same content_hash
# with a different prompt_version invalidates the cached classification.
PROMPT_VERSION = "v1"

Category = Literal["ai_context", "user_doc", "ops_doc", "skip"]
ALLOWED_CATEGORIES: tuple[Category, ...] = (
    "ai_context",
    "user_doc",
    "ops_doc",
    "skip",
)


@dataclass
class ClassificationResult:
    category: Category
    reason: str
    prompt_version: str
    failed: bool = False


class Classifier(Protocol):
    async def classify(self, candidate: MdCandidate) -> ClassificationResult: ...


# ── rule-based pre-filter ────────────────────────────────────────────


_FILENAME_PATTERNS: tuple[tuple[re.Pattern[str], Category, str], ...] = (
    (re.compile(r"(^|/)LICENSE(\.md)?$", re.IGNORECASE), "skip",
     "License file — not business context."),
    (re.compile(r"(^|/)CHANGELOG(\.md)?$", re.IGNORECASE), "skip",
     "Changelog — version history, not business context."),
    (re.compile(r"(^|/)CONTRIBUTING(\.md)?$", re.IGNORECASE), "skip",
     "Contribution guide — process doc, not business context."),
    (re.compile(r"(^|/)CODE_OF_CONDUCT(\.md)?$", re.IGNORECASE), "skip",
     "Code of conduct — process doc, not business context."),
    (re.compile(r"(^|/)SECURITY(\.md)?$", re.IGNORECASE), "ai_context",
     "Service-level SECURITY.md typically describes security design — useful AI context."),
    (re.compile(r"(^|/)\.github/.*", re.IGNORECASE), "skip",
     "GitHub config (issue templates, PR templates) — not business context."),
    (re.compile(r"(^|/)docs?/(ops|operations|runbook|deployment)/", re.IGNORECASE), "ops_doc",
     "Operations / runbook doc — out of scope for AI business context."),
)


class RuleBasedPrefilter:
    """Quick filename-based shortcuts. Returns None when no rule matches —
    caller falls back to the LLM."""

    def classify(self, candidate: MdCandidate) -> ClassificationResult | None:
        for pattern, category, reason in _FILENAME_PATTERNS:
            if pattern.search(candidate.doc_path):
                return ClassificationResult(
                    category=category,
                    reason=reason,
                    prompt_version=PROMPT_VERSION,
                )
        return None


# ── Anthropic-backed classifier ──────────────────────────────────────


_SYSTEM_PROMPT = (
    "You are a markdown-file classifier helping a security scanner decide "
    "which dev-authored docs to feed an AI for business context. You must "
    "respond with a single JSON object — no prose, no markdown fences."
)

# Truncate the file content shown to the model. Most business docs commit
# their purpose to the first ~500 lines; longer files don't classify better.
_CONTENT_CHARS_LIMIT = 3000


def _user_prompt(candidate: MdCandidate) -> str:
    body = candidate.content
    if len(body) > _CONTENT_CHARS_LIMIT:
        body = body[:_CONTENT_CHARS_LIMIT] + "\n…[truncated]"
    return (
        "Classify the following markdown file into exactly one of these "
        "categories:\n"
        "  - ai_context: business domain explanation, glossary, security "
        "design, known false positives, threat model — useful for an AI "
        "judging security findings.\n"
        "  - user_doc: end-user-facing docs (UI guide, FAQ).\n"
        "  - ops_doc: deployment, runbook, infrastructure setup, build.\n"
        "  - skip: changelog, license, contributing guide, issue template, "
        "or mostly empty / placeholder.\n\n"
        "Output JSON only, no other text:\n"
        '  {"category": "<one of the four>", "reason": "<one short sentence>"}\n\n'
        f"File path: {candidate.doc_path}\n"
        "File content:\n```\n"
        f"{body}\n"
        "```"
    )


class AnthropicClassifier:
    """LLM-backed classifier — calls Claude's Messages API via httpx.

    Stateless; safe to share. If `api_key` is None, every call returns a
    failed-skip result (graceful degradation when API key not configured).
    """

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        timeout: float | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else settings.ANTHROPIC_API_KEY
        self._model = model or settings.LLM_CLASSIFIER_MODEL
        self._base_url = (base_url or settings.LLM_API_BASE).rstrip("/")
        self._timeout = timeout if timeout is not None else settings.LLM_TIMEOUT_SECONDS
        self._client = client  # injectable for tests; if None, one is built per-call

    async def classify(self, candidate: MdCandidate) -> ClassificationResult:
        if not self._api_key:
            logger.warning(
                "AnthropicClassifier: ANTHROPIC_API_KEY not set; "
                "treating %s as skip+failed",
                candidate.doc_path,
            )
            return ClassificationResult(
                category="skip",
                reason="LLM key not configured",
                prompt_version=PROMPT_VERSION,
                failed=True,
            )

        payload = {
            "model": self._model,
            "max_tokens": 256,
            "system": _SYSTEM_PROMPT,
            "messages": [{"role": "user", "content": _user_prompt(candidate)}],
        }
        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        url = f"{self._base_url}/v1/messages"

        try:
            if self._client is not None:
                resp = await self._client.post(
                    url, json=payload, headers=headers, timeout=self._timeout
                )
            else:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    resp = await client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            body = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning(
                "AnthropicClassifier: API call failed for %s: %s",
                candidate.doc_path, exc,
            )
            return _failed_skip("LLM call failed")

        return _parse_response(body, candidate.doc_path)


def _failed_skip(reason: str) -> ClassificationResult:
    return ClassificationResult(
        category="skip",
        reason=reason,
        prompt_version=PROMPT_VERSION,
        failed=True,
    )


def _parse_response(body: dict, doc_path: str) -> ClassificationResult:
    """Extract the JSON object from Claude's response. Strict validation —
    anything off-spec maps to failed-skip per ADR-0011 G3."""
    try:
        content_blocks = body["content"]
        text = "".join(
            block["text"] for block in content_blocks
            if block.get("type") == "text"
        )
    except (KeyError, TypeError) as exc:
        logger.warning(
            "AnthropicClassifier: malformed envelope for %s: %s",
            doc_path, exc,
        )
        return _failed_skip("Malformed LLM response envelope")

    # Strip ``` fences in case the model adds them despite instruction
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.DOTALL).strip()

    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        logger.warning(
            "AnthropicClassifier: non-JSON output for %s: %r",
            doc_path, text[:200],
        )
        return _failed_skip("Non-JSON LLM output")

    category = obj.get("category")
    reason = obj.get("reason", "")
    if category not in ALLOWED_CATEGORIES:
        logger.warning(
            "AnthropicClassifier: invalid category %r for %s",
            category, doc_path,
        )
        return _failed_skip(f"Invalid category: {category!r}")
    if not isinstance(reason, str):
        reason = str(reason)

    return ClassificationResult(
        category=category,
        reason=reason or "(no reason given)",
        prompt_version=PROMPT_VERSION,
    )


# ── AIClient-backed classifier (preferred) ──────────────────────────


class AIClientClassifier:
    """LLM-backed classifier that delegates to the shared `AIClient`
    abstraction (build_ai_client()), so it inherits whatever transport
    the rest of the AI engine uses — direct Anthropic API, OpenAI-
    compatible endpoint, or the `claude` CLI subprocess.

    Why this exists alongside `AnthropicClassifier`:
      - `AnthropicClassifier` calls `/v1/messages` over httpx directly.
        That works when ANTHROPIC_API_KEY is a real key, but fails
        when the project is configured for a corporate gateway that
        only allows the `claude` CLI client (gateway returns 403
        client_not_allowed for raw API calls).
      - This class goes through `build_ai_client()` instead, picking
        up `LLM_CLIENT_TYPE=claude_cli` automatically. No httpx,
        no x-api-key header — same path as the AI engine itself.

    Old tests targeting `AnthropicClassifier` continue to work; new
    code (and `CompositeClassifier` by default) uses this class.
    """

    def __init__(
        self,
        *,
        client: "AIClient | None" = None,
        model: str | None = None,
    ) -> None:
        # Lazy import to avoid circular dep (classifier ← ai.client ← ai package).
        from app.services.engines.ai.client import build_ai_client
        self._client = client or build_ai_client(
            model=model or settings.LLM_CLASSIFIER_MODEL,
        )

    async def classify(self, candidate: MdCandidate) -> ClassificationResult:
        if not self._client.is_configured():
            logger.warning(
                "AIClientClassifier: backend not configured; "
                "treating %s as skip+failed",
                candidate.doc_path,
            )
            return _failed_skip("LLM backend not configured")

        result = await self._client.complete(
            system=_SYSTEM_PROMPT,
            user=_user_prompt(candidate),
        )
        if result.failed:
            logger.warning(
                "AIClientClassifier: LLM call failed for %s: %s",
                candidate.doc_path, result.failure_reason,
            )
            return _failed_skip(result.failure_reason or "LLM call failed")

        return _parse_text_response(result.text, candidate.doc_path)


def _parse_text_response(
    text: str, doc_path: str,
) -> ClassificationResult:
    """Parse a raw LLM text response (already extracted from envelope)
    into a ClassificationResult. Reused by AIClientClassifier so it
    doesn't have to know about the Anthropic-specific envelope shape."""
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.DOTALL).strip()

    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        logger.warning(
            "Classifier: non-JSON output for %s: %r",
            doc_path, text[:200],
        )
        return _failed_skip("Non-JSON LLM output")

    category = obj.get("category")
    reason = obj.get("reason", "")
    if category not in ALLOWED_CATEGORIES:
        logger.warning(
            "Classifier: invalid category %r for %s",
            category, doc_path,
        )
        return _failed_skip(f"Invalid category: {category!r}")
    if not isinstance(reason, str):
        reason = str(reason)

    return ClassificationResult(
        category=category,
        reason=reason or "(no reason given)",
        prompt_version=PROMPT_VERSION,
    )


# ── Composite — prefilter then LLM fallback ──────────────────────────


class CompositeClassifier:
    """The production classifier: prefilter for cheap shortcuts, LLM for
    everything else. Use this in the discovery pipeline."""

    def __init__(
        self,
        *,
        prefilter: RuleBasedPrefilter | None = None,
        llm: Classifier | None = None,
    ) -> None:
        self._prefilter = prefilter or RuleBasedPrefilter()
        # AIClientClassifier delegates to build_ai_client() so it honors
        # LLM_CLIENT_TYPE (incl. claude_cli for gateway-restricted envs).
        # Legacy AnthropicClassifier (raw API + x-api-key) still importable
        # for tests / direct API use, but not the default.
        self._llm: Classifier = llm or AIClientClassifier()

    async def classify(self, candidate: MdCandidate) -> ClassificationResult:
        rule_hit = self._prefilter.classify(candidate)
        if rule_hit is not None:
            return rule_hit
        return await self._llm.classify(candidate)


# ── Batch helper ─────────────────────────────────────────────────────


async def classify_candidates(
    candidates: list[MdCandidate],
    *,
    classifier: Classifier | None = None,
    concurrency: int | None = None,
) -> list[DiscoveredDoc]:
    """Classify every candidate and convert the kept ones into
    `DiscoveredDoc` entries ready for DB write-back.

    FEAT-018: docs classified as `ai_context` / `user_doc` / `ops_doc` are
    ALL returned (carrying their `classification`) so the console can see
    them; only `skip` is dropped. AI-context feeding is decided later at
    read time by `classification` (see knowledge/context.py) — persisting a
    `user_doc` does NOT put it in front of the AI. The classifier LLM call
    already ran for every candidate, so keeping non-`ai_context` results is
    free (previously they were computed then discarded).
    """
    if not candidates:
        return []

    classifier = classifier or CompositeClassifier()
    concurrency = concurrency or settings.LLM_CLASSIFIER_CONCURRENCY
    sem = asyncio.Semaphore(concurrency)

    async def one(cand: MdCandidate) -> DiscoveredDoc | None:
        async with sem:
            result = await classifier.classify(cand)
        if result.category == "skip":
            return None
        return DiscoveredDoc(
            doc_path=cand.doc_path,
            content=cand.content,
            content_hash=cand.content_hash,
            source="ai_detected",
            classification=result.category,
            classification_reason=result.reason,
            classifier_prompt_version=result.prompt_version,
        )

    tasks = [asyncio.create_task(one(c)) for c in candidates]
    settled = await asyncio.gather(*tasks)
    return [d for d in settled if d is not None]
