"""AI 合成层——系统画像里唯一调 LLM 的一步。

确定性层(framework + aggregate)给出事实;这里让模型基于事实产出:
  - narrative:面向安全工程师的系统概述(markdown)。
  - key_flows:命名的关键请求流(每条含 name + steps + 一句 narrative)。

失败保底(仿 engines/ai/verifier.py):任何失败(未配置 / 网络 / 解析)都返回一个
降级 SynthResult(narrative 说明"AI 合成不可用",key_flows 空),绝不抛穿——
画像的确定性部分照常落库。SYSTEM_PROMPT 是 PROFILE_VERSION 指纹输入(version.py)。
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field

from app.services.engines.ai.client import AIClient, parse_json_response
from app.services.profiling.framework import FrameworkFacts

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = (
    "You are a security architect profiling a backend service from static "
    "analysis facts. You are given the derived framework/tech-stack, an "
    "attack-surface summary (endpoint counts + risk levels), a risk summary "
    "(open findings by severity), the outbound/cross-service topology, a "
    "pentest-recon block (entry points, trust boundaries, injection "
    "candidates), and a business-context blob. Produce a concise SYSTEM "
    "PROFILE for a security engineer preparing a penetration test.\n\n"
    "Return STRICT JSON only, no prose outside it, with this shape:\n"
    "{\n"
    '  "narrative": "<markdown, <= 500 words: what this system is, its '
    'architecture layers, primary tech flow, and — grounded ONLY in the facts '
    'given — the top attack-surface/risk observations and where a pentester '
    'should look first (entry points, trust boundaries, injection candidates)>",\n'
    '  "key_flows": [\n'
    '    {"name": "<short flow name>", "steps": ["<step>", "..."], '
    '"narrative": "<one sentence>"}\n'
    "  ]\n"
    "}\n"
    "Rules: ground every claim in the given facts; do NOT invent endpoints, "
    "CVEs, dependencies, or auth status. Network reachability (external vs "
    "internal) is NOT derivable here — do not assert it. If evidence is thin, "
    "say so. 3-6 key_flows max."
)

_MAX_CTX_CHARS = 24000


@dataclass
class SynthResult:
    narrative: str = ""
    key_flows: list[dict] = field(default_factory=list)
    input_tokens: int | None = None
    output_tokens: int | None = None
    model: str | None = None
    failed: bool = False


def _degraded(reason: str) -> SynthResult:
    return SynthResult(
        narrative=(
            "_(AI 合成不可用,以下画像仅含确定性聚合结果。原因:"
            f"{reason})_"
        ),
        failed=True,
    )


def build_user_prompt(
    *,
    service_name: str,
    facts: FrameworkFacts,
    surface: dict,
    risk: dict,
    flow: dict,
    recon: dict,
    ai_context: str,
) -> str:
    ctx = ai_context[:_MAX_CTX_CHARS] if ai_context else "(无业务上下文)"
    return (
        f"# Service: {service_name}\n\n"
        f"## Framework facts (derived)\n```json\n"
        f"{json.dumps(facts.to_dict(), ensure_ascii=False, indent=2)}\n```\n\n"
        f"## Attack surface (aggregate; ids reference service_interfaces)\n"
        f"```json\n{json.dumps(surface, ensure_ascii=False)}\n```\n\n"
        f"## Risk (aggregate; ids reference findings)\n"
        f"```json\n{json.dumps(risk, ensure_ascii=False)}\n```\n\n"
        f"## Flow topology\n```json\n{json.dumps(flow, ensure_ascii=False)}\n```\n\n"
        f"## Pentest recon (entry points / trust boundaries / injection candidates)\n"
        f"```json\n{json.dumps(recon, ensure_ascii=False)}\n```\n\n"
        f"## Business context\n{ctx}\n"
    )


async def synthesize(
    *,
    service_name: str,
    facts: FrameworkFacts,
    surface: dict,
    risk: dict,
    flow: dict,
    recon: dict,
    ai_context: str,
    client: AIClient,
    model: str | None = None,
) -> SynthResult:
    """一次 LLM 调用产出 narrative + key_flows;任何失败降级不抛穿。"""
    if not client.is_configured():
        return _degraded("LLM 未配置")

    user = build_user_prompt(
        service_name=service_name, facts=facts, surface=surface,
        risk=risk, flow=flow, recon=recon, ai_context=ai_context,
    )
    try:
        completion = await client.complete(
            system=SYSTEM_PROMPT, user=user, model=model,
        )
    except Exception as exc:  # noqa: BLE001 — LLM plumbing must never abort scan
        logger.warning("system-profile synth call failed: %s", exc)
        return _degraded(f"调用异常 {type(exc).__name__}")

    if completion.failed:
        return _degraded(completion.failure_reason or "LLM 调用失败")

    data = parse_json_response(completion.text)
    if not isinstance(data, dict):
        return _degraded("模型输出非 JSON")

    narrative = data.get("narrative")
    key_flows = _sanitize_flows(data.get("key_flows"))
    return SynthResult(
        narrative=narrative if isinstance(narrative, str) and narrative else
        "_(模型未产出叙述)_",
        key_flows=key_flows,
        input_tokens=completion.input_tokens,
        output_tokens=completion.output_tokens,
        model=completion.model or model,
    )


def _sanitize_flows(raw) -> list[dict]:
    """只保留形状正确的 flow 项,防模型乱填字段污染落库。"""
    if not isinstance(raw, list):
        return []
    out: list[dict] = []
    for item in raw[:6]:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        steps = item.get("steps")
        if not isinstance(name, str) or not name:
            continue
        clean_steps = [s for s in steps if isinstance(s, str)] if isinstance(steps, list) else []
        note = item.get("narrative")
        out.append({
            "name": name[:120],
            "steps": clean_steps[:12],
            "narrative": note if isinstance(note, str) else "",
        })
    return out
