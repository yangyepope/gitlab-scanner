"""DB writer for service_system_profiles — one row per (project, service, sha).

`upsert_system_profile` 幂等落库(仿 knowledge/writer.py:dialect 无关
SELECT-then-INSERT/UPDATE)。`has_current_profile` 供扫描阶段做 resume 判断:
该 sha 已有当前 generator_version 的画像 → 跳过重生成。
"""
from __future__ import annotations

import logging
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ServiceSystemProfileRow
from app.services.profiling.builder import ProfileResult

logger = logging.getLogger(__name__)


async def has_current_profile(
    session: AsyncSession,
    *,
    service_name: str,
    sha: str,
    project: str,
    generator_version: str,
) -> bool:
    """True if a profile row for this (project, service, sha) already exists at
    the current generator_version (→ scan stage can skip regeneration)."""
    row = (await session.scalars(
        select(ServiceSystemProfileRow).where(
            ServiceSystemProfileRow.project == project,
            ServiceSystemProfileRow.service_name == service_name,
            ServiceSystemProfileRow.sha == sha,
        )
    )).first()
    return row is not None and row.generator_version == generator_version


async def upsert_system_profile(
    session: AsyncSession,
    *,
    service_name: str,
    sha: str,
    project: str,
    result: ProfileResult,
) -> bool:
    """Insert or update the profile row. Returns True if inserted, False if
    updated. Caller controls the transaction/commit."""
    now = datetime.now()
    existing = (await session.scalars(
        select(ServiceSystemProfileRow).where(
            ServiceSystemProfileRow.project == project,
            ServiceSystemProfileRow.service_name == service_name,
            ServiceSystemProfileRow.sha == sha,
        )
    )).first()

    if existing is None:
        session.add(ServiceSystemProfileRow(
            service_name=service_name,
            project=project,
            sha=sha,
            framework=result.framework,
            surface=result.surface,
            flow=result.flow,
            risks=result.risks,
            recon=result.recon,
            narrative=result.narrative,
            generator_version=result.generator_version,
            model=result.model,
            input_tokens=result.input_tokens,
            output_tokens=result.output_tokens,
            generated_at=now,
        ))
        await session.flush()
        return True

    existing.framework = result.framework
    existing.surface = result.surface
    existing.flow = result.flow
    existing.risks = result.risks
    existing.recon = result.recon
    existing.narrative = result.narrative
    existing.generator_version = result.generator_version
    existing.model = result.model
    existing.input_tokens = result.input_tokens
    existing.output_tokens = result.output_tokens
    existing.generated_at = now
    await session.flush()
    return False
