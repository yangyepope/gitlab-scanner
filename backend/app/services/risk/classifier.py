"""Interface risk classifier.

Mirrors `app/services/knowledge/classifier.py`:
  - a `RiskClassifier` Protocol,
  - a deterministic `RuleBasedRiskPrefilter` (zero-token, handles the
    obvious-low endpoints — error pages, actuator/health),
  - an `LLMRiskClassifier` that goes through `build_ai_client()` (honours
    LLM_CLIENT_TYPE=claude_cli for the corporate gateway),
  - a `CompositeRiskClassifier` = prefilter → LLM fallback.

The classification result lands on ServiceInterfaceRow's four enriched
columns (risk_level / sensitivity / op_type / business_summary), written
by `risk/writer.py`. This module only decides the values.

Closed enums are validated strictly — any off-enum value from the LLM
falls back to a safe default (P2 / public / read) with failed=True, so a
hallucinated label can never poison downstream prioritization.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Protocol

from app.core.config import settings
from app.services.risk.inputs import InterfaceRiskInput

logger = logging.getLogger(__name__)

PROMPT_VERSION = "v1"

# Closed enums — the LLM must pick from these; off-enum → safe default.
ALLOWED_RISK = ("P0", "P1", "P2")
ALLOWED_SENSITIVITY = ("public", "internal", "user-data", "financial", "admin")
ALLOWED_OP_TYPE = ("read", "write", "delete", "admin")

# Safe defaults applied on parse failure / off-enum / LLM unavailable.
_DEFAULT_RISK = "P2"
_DEFAULT_SENSITIVITY = "public"
_DEFAULT_OP_TYPE = "read"


@dataclass
class RiskClassification:
    risk_level: str = _DEFAULT_RISK
    sensitivity: str = _DEFAULT_SENSITIVITY
    op_type: str = _DEFAULT_OP_TYPE
    business_summary: str = ""
    reason: str = ""
    prompt_version: str = PROMPT_VERSION
    failed: bool = False
    # LLM cost observability (FEAT-009) — token usage of the classify call.
    # None for the rule-based prefilter (zero-token) path.
    input_tokens: int | None = None
    output_tokens: int | None = None
    model: str | None = None


def _safe_default(reason: str) -> RiskClassification:
    return RiskClassification(reason=reason, failed=True)


class RiskClassifier(Protocol):
    async def classify(self, ctx: InterfaceRiskInput) -> RiskClassification: ...


# ── Rule-based prefilter ──────────────────────────────────────────────

# Class-name signatures that mark error-page controllers. Matched against
# the CLASS segment of the handler FQN (not the method) and requires a
# Controller/Handler/Advice suffix, so a business method like
# `getFrontendErrorCodes` is NOT mistaken for an error page.
_ERROR_HANDLER_RE = re.compile(r"(?i)(exception|error)\w*(controller|handler|advice)\b")
# Numeric error-page paths (/404, /500, /5xx, /error).
_ERROR_PATH_RE = re.compile(r"^/(?:[45]\d{2}|error)\b")
# Ops/infra endpoints that are not business attack surface.
_INFRA_PATH_RE = re.compile(
    r"^/(?:actuator|health|healthz|readyz|livez|metrics|prometheus|info)\b"
)
# Handler/path tokens that ALWAYS deserve LLM judgement (never short-circuit
# these to low — they're the high-value endpoints).
_ESCALATE_RE = re.compile(
    r"(?i)(auth|login|logout|token|oauth|sso|password|credential|secret|"
    r"admin|root|sudo|privilege|grant|role|permission|"
    r"pay|payment|billing|invoice|order|wallet|fund|transfer|withdraw|"
    r"tenant|user|account|delete|remove|export|upload|exec|command)"
)


class RuleBasedRiskPrefilter:
    """Deterministic, zero-token. Returns a RiskClassification for the
    obvious-low cases, or None to escalate to the LLM.

    Conservative by design: only confidently classifies LOW endpoints
    (error pages, ops/infra). Anything matching a high-value token, or
    anything ambiguous, returns None so the LLM reads the code and decides.
    """

    def classify(self, ctx: InterfaceRiskInput) -> RiskClassification | None:
        handler = ctx.handler or ""
        path = ctx.path or ""

        # Never short-circuit high-value endpoints.
        if _ESCALATE_RE.search(handler) or _ESCALATE_RE.search(path):
            return None

        # Error-page handlers → P2 / public / read.
        if _ERROR_HANDLER_RE.search(handler) or _ERROR_PATH_RE.match(path):
            return RiskClassification(
                risk_level="P2",
                sensitivity="public",
                op_type="read",
                business_summary="Error-page / exception handler.",
                reason="rule: error-page handler",
                failed=False,
            )

        # Ops/infra endpoints → P2 / internal / read.
        if _INFRA_PATH_RE.match(path):
            return RiskClassification(
                risk_level="P2",
                sensitivity="internal",
                op_type="read",
                business_summary="Operational/infra endpoint (health/metrics).",
                reason="rule: ops/infra endpoint",
                failed=False,
            )

        return None


# ── LLM classifier ────────────────────────────────────────────────────

_SYSTEM_PROMPT = f"""You are a security risk classifier for HTTP API endpoints.
Given one endpoint's metadata + handler source, assign a risk profile.

Output STRICT JSON only (no prose, no markdown fences):
{{
  "risk_level": "P0|P1|P2",
  "sensitivity": "public|internal|user-data|financial|admin",
  "op_type": "read|write|delete|admin",
  "business_summary": "<one concise sentence: what this endpoint does>",
  "reason": "<one sentence: why this risk level>"
}}

risk_level guide:
- P0: handles auth/credentials, money/payments, admin/privilege ops, mass
  data export, tenant-isolation boundaries, or destructive actions on
  sensitive data. A bug here is critical.
- P1: writes/mutates user or business data, or reads sensitive user data.
- P2: read-only public/non-sensitive data, health/error/static endpoints.

sensitivity = what data class it touches. op_type = the dominant operation.
Pick the closest enum value; never invent new values."""


def _user_prompt(ctx: InterfaceRiskInput) -> str:
    return f"""## Service business context
{ctx.business_context_excerpt}

## Endpoint
{ctx.http_method} {ctx.path}
handler: {ctx.handler or "(unknown)"}
doc: {ctx.description or "(none)"}

## Handler source
```
{ctx.handler_code_excerpt}
```

Classify this endpoint. Respond with bare JSON only."""


def _parse_response(text: str, *, where: str) -> RiskClassification:
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.DOTALL).strip()
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        logger.warning("RiskClassifier: non-JSON output for %s: %r", where, text[:200])
        return _safe_default("Non-JSON LLM output")
    if not isinstance(obj, dict):
        return _safe_default("LLM output not an object")

    risk = obj.get("risk_level")
    sens = obj.get("sensitivity")
    op = obj.get("op_type")
    summary = obj.get("business_summary", "")
    reason = obj.get("reason", "")

    # Strict enum validation — off-enum → safe default, flagged failed.
    bad = []
    if risk not in ALLOWED_RISK:
        bad.append(f"risk_level={risk!r}")
        risk = _DEFAULT_RISK
    if sens not in ALLOWED_SENSITIVITY:
        bad.append(f"sensitivity={sens!r}")
        sens = _DEFAULT_SENSITIVITY
    if op not in ALLOWED_OP_TYPE:
        bad.append(f"op_type={op!r}")
        op = _DEFAULT_OP_TYPE
    if not isinstance(summary, str):
        summary = str(summary)
    if not isinstance(reason, str):
        reason = str(reason)

    if bad:
        logger.warning("RiskClassifier: off-enum for %s: %s", where, ", ".join(bad))
        return RiskClassification(
            risk_level=risk, sensitivity=sens, op_type=op,
            business_summary=summary, reason=reason or "off-enum values",
            failed=True,
        )
    return RiskClassification(
        risk_level=risk, sensitivity=sens, op_type=op,
        business_summary=summary, reason=reason, failed=False,
    )


class LLMRiskClassifier:
    """Classifies via the shared AIClient (honours LLM_CLIENT_TYPE)."""

    def __init__(self, *, client=None, model: str | None = None) -> None:
        # Lazy import to avoid circular dep (risk ← ai.client ← ai package).
        from app.services.engines.ai.client import build_ai_client
        self._client = client or build_ai_client(
            model=model or settings.LLM_RISK_CLASSIFIER_MODEL,
        )

    async def classify(self, ctx: InterfaceRiskInput) -> RiskClassification:
        where = f"{ctx.http_method} {ctx.path}"
        if not self._client.is_configured():
            logger.warning("LLMRiskClassifier: backend not configured; %s → default", where)
            return _safe_default("LLM backend not configured")
        result = await self._client.complete(
            system=_SYSTEM_PROMPT,
            user=_user_prompt(ctx),
        )
        if result.failed:
            logger.warning("LLMRiskClassifier: LLM failed for %s: %s", where, result.failure_reason)
            return _safe_default(result.failure_reason or "LLM call failed")
        rc = _parse_response(result.text, where=where)
        rc.input_tokens = getattr(result, "input_tokens", None)
        rc.output_tokens = getattr(result, "output_tokens", None)
        rc.model = getattr(result, "model", None)
        return rc


class CompositeRiskClassifier:
    """Prefilter (zero-token) → LLM fallback. The production default."""

    def __init__(self, *, prefilter=None, llm=None) -> None:
        self._prefilter = prefilter if prefilter is not None else RuleBasedRiskPrefilter()
        self._llm = llm if llm is not None else LLMRiskClassifier()

    async def classify(self, ctx: InterfaceRiskInput) -> RiskClassification:
        rule_hit = self._prefilter.classify(ctx)
        if rule_hit is not None:
            return rule_hit
        return await self._llm.classify(ctx)


# ── Classification-logic version (FIX-007) ────────────────────────────
# The interface_risk_runs resume marker is keyed by this version. Folding a
# fingerprint of the ACTUAL classification logic (prefilter regexes + LLM
# system prompt) into it means: change any rule/prompt → version changes →
# stale (service, sha) classifications no longer match the resume filter and
# get RE-JUDGED on the next scan. Without this, a fix like the
# `getFrontendErrorCodes` guard never reaches already-classified shas
# (the mislabel lingers because risk classification "resumes" and skips them).
import hashlib as _hashlib

_CLASSIFY_LOGIC_FINGERPRINT = _hashlib.sha256(
    "\x1f".join([
        PROMPT_VERSION,
        _ERROR_HANDLER_RE.pattern,
        _ERROR_PATH_RE.pattern,
        _INFRA_PATH_RE.pattern,
        _ESCALATE_RE.pattern,
        _SYSTEM_PROMPT,
    ]).encode("utf-8")
).hexdigest()[:8]

# Used as the interface_risk_runs resume key (NOT PROMPT_VERSION directly).
CLASSIFY_VERSION = f"{PROMPT_VERSION}+{_CLASSIFY_LOGIC_FINGERPRINT}"
