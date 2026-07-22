"""SystemProfileBuilder — 系统画像编排器(确定性 + 一次 AI 合成)。

一次 build() 产出一个 ProfileResult:
  1. 确定性框架检测(framework.detect_framework,fs 遍历走线程池不阻塞事件循环)。
  2. 读 DB 聚合暴露面 / 风险 / 技术流程拓扑(aggregate,存 id 引用不复制)。
  3. 一次 AI 合成叙述 + 关键流(synth,失败降级不抛穿)。

AI 失败不影响确定性部分落库;fs/DB 异常向上抛给扫描阶段(它 soft-fail 兜底,
不炸整扫)。构造函数 lazy-default AI client(仿 risk classifier),导入本模块
不触发 AI 客户端构建。
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from app.services.engines.ai.client import AIClient
from app.services.profiling import aggregate
from app.services.profiling.framework import detect_framework
from app.services.profiling.synth import synthesize
from app.services.profiling.version import PROFILE_VERSION

logger = logging.getLogger(__name__)


@dataclass
class ProfileResult:
    framework: dict = field(default_factory=dict)
    surface: dict = field(default_factory=dict)
    flow: dict = field(default_factory=dict)
    risks: dict = field(default_factory=dict)
    recon: dict = field(default_factory=dict)
    narrative: str | None = None
    generator_version: str = PROFILE_VERSION
    model: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None


class SystemProfileBuilder:
    def __init__(self, *, client: AIClient | None = None, model: str | None = None) -> None:
        self._client = client
        if model is None:
            from app.core.config import settings
            model = settings.SYSTEM_PROFILE_MODEL or settings.AI_ENGINE_MODEL
        self._model = model

    def _get_client(self) -> AIClient:
        if self._client is None:
            # Lazy — importing this module must not build an AI client.
            from app.services.engines.ai.client import build_ai_client
            self._client = build_ai_client(model=self._model)
        return self._client

    async def build(
        self,
        session: AsyncSession,
        *,
        service_name: str,
        sha: str,
        project: str = "default",
        code_root: Path,
        declared_language: str | None = None,
        declared_framework: str | None = None,
    ) -> ProfileResult:
        # 1) deterministic framework detection off the event loop (fs walk).
        facts = await asyncio.to_thread(
            detect_framework,
            code_root,
            declared_language=declared_language,
            declared_framework=declared_framework,
        )
        return await self._aggregate_and_synth(
            session, service_name=service_name, sha=sha, project=project,
            framework=facts.to_dict(),
        )

    async def rebuild(
        self,
        session: AsyncSession,
        *,
        service_name: str,
        sha: str,
        project: str = "default",
        framework: dict,
    ) -> ProfileResult:
        """Regenerate without source: reuse already-derived framework facts
        (same sha = same code = same framework) and only refresh the DB
        aggregates + AI narrative. Used by the admin regenerate endpoint so it
        needn't re-pull source."""
        return await self._aggregate_and_synth(
            session, service_name=service_name, sha=sha, project=project,
            framework=framework,
        )

    async def _aggregate_and_synth(
        self,
        session: AsyncSession,
        *,
        service_name: str,
        sha: str,
        project: str,
        framework: dict,
    ) -> ProfileResult:
        # DB aggregates (surface / risk / flow) — id references only.
        surface = await aggregate.aggregate_surface(
            session, service_name=service_name, project=project,
        )
        risks = await aggregate.aggregate_risk(
            session, service_name=service_name, project=project,
        )
        flow = await aggregate.aggregate_flow(
            session, service_name=service_name, project=project,
        )
        recon = await aggregate.aggregate_recon(
            session, service_name=service_name, project=project,
        )

        # Business context (best-effort) + one AI synthesis call.
        ai_context = ""
        try:
            from app.services.knowledge.context import build_ai_context
            ai_context = await build_ai_context(
                session, service_name=service_name, sha=sha, project=project,
            )
        except Exception:  # noqa: BLE001 — context is optional grounding
            logger.warning(
                "system-profile: build_ai_context failed for %s (continuing)",
                service_name, exc_info=True,
            )

        facts = _FactsView(framework)
        synth = await synthesize(
            service_name=service_name, facts=facts, surface=surface,
            risk=risks, flow=flow, recon=recon, ai_context=ai_context,
            client=self._get_client(), model=self._model,
        )
        flow["key_flows"] = synth.key_flows

        return ProfileResult(
            framework=framework,
            surface=surface,
            flow=flow,
            risks=risks,
            recon=recon,
            narrative=synth.narrative,
            generator_version=PROFILE_VERSION,
            model=synth.model,
            input_tokens=synth.input_tokens,
            output_tokens=synth.output_tokens,
        )


class _FactsView:
    """Adapts a framework dict back to the `.to_dict()` surface synth expects,
    so build() (FrameworkFacts) and rebuild() (stored dict) share one synth."""

    def __init__(self, data: dict) -> None:
        self._data = data

    def to_dict(self) -> dict:
        return self._data

