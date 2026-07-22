"""Adversarial finding verifier — second-pass LLM that tries to REFUTE
each AI finding before it's persisted.

Why this exists
---------------
Standard AI scans have a recurring failure mode: pattern-match on
controller-layer code (e.g. `@RequestBody Entity`) triggers a finding,
but the service layer underneath does server-side cleanup that
neutralises the supposed risk. AI saw the controller, didn't connect
the service-layer mitigation, reports a finding that isn't really
exploitable.

Concrete real example (aam-parent 2026-06-21 scan):
  finding #577 — `LanguageController.addLanguage(@RequestBody Language)`
  → AI claims mass-assignment via `isDefault=1` bypasses /default.
  → reality: `LanguageService.addLanguage()` does
      `language.setIsDefault(0)` as line 75. Attack impossible.

This module runs each candidate finding through a second prompt whose
job is to **refute** the finding. Findings that survive a fair-shake
attempt at refutation are persisted; refuted ones are dropped (or
attached with `verified=false`, depending on config).

Design notes
------------
- Independent prompt — the verifier has its OWN system prompt that's
  TILTED toward refutation (looking for service-layer cleanup, framework
  defaults, validator pipelines, etc.). Symmetric prompts (a generic
  "verify this") tend to anchor on the original claim.
- Uses the same AIClient + sha + budget as the detector — so cost
  doubles. The user opted into this by setting AI_ENGINE_VERIFY=true.
- Returns structured {refuted: bool, reason: str} — operator can grep
  why a finding was killed.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, replace

from .client import AIClient, parse_json_response

logger = logging.getLogger(__name__)


# ── prompts ──────────────────────────────────────────────────────────


VERIFIER_SYSTEM_PROMPT = """You are an adversarial security finding verifier.

You receive a security finding produced by a previous AI scanner. Your job:
**try to REFUTE this finding**. Default toward refutation when uncertain —
the calling scanner has already flagged this, and false positives cost
more trust than missed findings (those get caught in the next scan).

A finding deserves to be REFUTED when ANY of the following is true:

1. **Server-side field overwrite.** The service or repository layer
   explicitly resets the field that the finding claims is attacker-
   controlled. Common patterns:
   - `entity.setId(null)` / `entity.setIsDefault(0)` / `entity.setStatus(X)`
     right after `@RequestBody` arrival.
   - `@JsonIgnore` on the entity field.
   - DTO conversion that drops the field before service layer.
   - MyBatis-Plus / JPA `@TableField(fill=INSERT)` auto-fills.

2. **Framework-level guard.** The framework provides automatic protection
   that the finding overlooks:
   - Spring's CSRF token enforcement for POST/PUT/DELETE.
   - JPA's `@Version` for optimistic concurrency.
   - Spring Security's method-level @PreAuthorize that's inherited from
     a parent class or interface.

3. **Deployment-context exclusion.** The HARD CONSTRAINTS section of the
   audit context explicitly says this attack vector is out of scope for
   this deployment (e.g. single-admin model → no cross-user BOLA exists).

4. **Reachability gone.** The vulnerable code path is unreachable in
   practice — gated by feature flag set to off, behind admin-only auth
   that's already verified, or in a code path that the call graph shows
   is never invoked.

5. **Theoretical without exploit chain.** The finding describes a risk
   pattern but doesn't show how an attacker would reach it. SAST patterns
   without a credible attacker model are speculative.

A finding deserves to be CONFIRMED when:

- The vulnerability is reproducible from a network-reachable input.
- No mitigation exists in any layer of the code shown to you.
- The CWE anchor genuinely matches what the code does.

**Business-risk weighting.** The "API Surface" section of the project
context tags each endpoint with `risk=P0|P1|P2` and `sensitivity=...`.
Use these as a tie-breaker when uncertain:
- On a `risk=P2 sensitivity=public/internal` endpoint (error pages,
  health/metrics, read-only public data), lean toward REFUTING marginal
  findings — the blast radius is low and FP cost dominates.
- On a `risk=P0` endpoint (auth, payments, admin, tenant isolation,
  destructive ops), demand a *concrete* mitigation before refuting — do
  NOT refute a P0 finding on "theoretical" grounds alone.

OUTPUT FORMAT — bare JSON object, no prose, no markdown fences:

  {
    "refuted": true | false,
    "reason": "<one sentence: which mitigation you found at which line, OR why no refutation possible>",
    "confidence": "high" | "medium" | "low"
  }

Be precise. Cite the file/line of the mitigation you found.
"""


VERIFIER_USER_TEMPLATE = """## Finding to verify

**Engine:** {engine}
**Rule:** {rule_id}
**Severity:** {severity}
**Location:** `{file_path}:{line_number}`
**CWE:** {cwe_id}

**Claim:** {message}

## Code scope (handler + transitively reachable code)

`{file_path}`

```
{code}
```

## Project deployment context

{service_context}

---

Try to refute the finding above using the rubric in your system prompt.
Output bare JSON only.
"""


# ── data ──────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class VerificationResult:
    refuted: bool
    reason: str
    confidence: str   # 'high' | 'medium' | 'low'
    raw: dict | None = None
    # LLM cost observability (FEAT-009) — token usage of THIS verify call,
    # when the backend reports it. Filled by verify_finding, not parse().
    input_tokens: int | None = None
    output_tokens: int | None = None
    model: str | None = None

    @classmethod
    def parse(cls, text: str) -> "VerificationResult | None":
        parsed = parse_json_response(text)
        if not isinstance(parsed, dict):
            return None
        refuted = bool(parsed.get("refuted", False))
        reason = str(parsed.get("reason", "")).strip()
        confidence = str(parsed.get("confidence", "medium")).lower()
        if confidence not in ("high", "medium", "low"):
            confidence = "medium"
        return cls(
            refuted=refuted, reason=reason, confidence=confidence, raw=parsed,
        )

    @classmethod
    def error(cls, reason: str) -> "VerificationResult":
        # On error, KEEP the finding (refuted=False). Better to over-report
        # than to silently drop based on a broken verifier.
        return cls(
            refuted=False, reason=f"verifier-error: {reason}",
            confidence="low", raw=None,
        )


# ── public entry point ──────────────────────────────────────────────


async def verify_finding(
    client: AIClient,
    *,
    engine: str,
    rule_id: str,
    severity: str,
    file_path: str,
    line_number: int | None,
    cwe_id: str | None,
    message: str,
    code: str,
    service_context: str,
) -> VerificationResult:
    """Run one verifier pass against one finding.

    Returns VerificationResult with refuted=True/False. Caller decides
    whether to drop or annotate.
    """
    user = VERIFIER_USER_TEMPLATE.format(
        engine=engine, rule_id=rule_id, severity=severity,
        file_path=file_path or "<unknown>",
        line_number=line_number if line_number is not None else "?",
        cwe_id=cwe_id or "<none>",
        message=message,
        code=code,
        service_context=service_context or "(no business context available)",
    )

    try:
        result = await client.complete(
            system=VERIFIER_SYSTEM_PROMPT,
            user=user,
        )
    except Exception as exc:
        logger.warning(
            "Verifier: LLM call raised for %s: %r", rule_id, exc,
        )
        return VerificationResult.error(f"llm-raised:{type(exc).__name__}")

    if result.failed:
        return VerificationResult.error(result.failure_reason or "llm-failed")

    parsed = VerificationResult.parse(result.text)
    if parsed is None:
        logger.warning(
            "Verifier: non-parseable output for %s — %r",
            rule_id, result.text[:200],
        )
        return VerificationResult.error("non-json-output")

    logger.info(
        "Verifier: rule=%s file=%s line=%s → refuted=%s confidence=%s reason=%s",
        rule_id, file_path or "?", line_number,
        parsed.refuted, parsed.confidence,
        parsed.reason[:120] if parsed.reason else "",
    )
    return replace(
        parsed,
        input_tokens=getattr(result, "input_tokens", None),
        output_tokens=getattr(result, "output_tokens", None),
        model=getattr(result, "model", None),
    )
