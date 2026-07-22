"""Multi-project store (FEAT-024 M1).

Projects + their services live in the DB (`projects` / `services`). The
runtime `ServiceGroupManifest` — which webhook routing, the mapper and the
scanner all consume unchanged — is ASSEMBLED from these rows. On first boot
the YAML manifest (settings.MANIFEST_PATH) is imported once under the
`default` project, after which the console manages projects/services via the
admin API without touching files.

Design notes:
  - `project` is a stable slug (the scoping dimension). `default` is seeded.
  - Assembly groups a project's services by their `group_name` into
    `ServiceGroup`s; each assembled `Service` carries `project`/`group` so
    downstream can attribute a routed service to its project.
  - We deliberately do NOT run `validate_layout()` on the DB-assembled
    manifest: a bad service in one project shouldn't brick startup for all.
"""
from __future__ import annotations

import logging
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ProjectRow, ServiceRecordRow
from app.models import Service, ServiceGroup
from app.services.manifest import ServiceGroupManifest

logger = logging.getLogger(__name__)

DEFAULT_PROJECT = "default"


async def ensure_project(
    session: AsyncSession, key: str, name: str | None = None,
) -> None:
    """Insert a project by key if absent (idempotent)."""
    exists = (await session.scalars(
        select(ProjectRow.id).where(ProjectRow.key == key)
    )).first()
    if exists is None:
        session.add(ProjectRow(
            key=key, name=name or key, enabled=True,
            created_at=datetime.now(), created_by="import",
        ))


async def import_manifest_to_db(
    session: AsyncSession, manifest: ServiceGroupManifest,
) -> int:
    """One-time import of a YAML-loaded manifest into the DB. Each manifest
    **group becomes its own project** (project key = group name) — there is
    no catch-all `default` project (ADR-0019 / FEAT-026). No-op if the
    services table already has rows (console edits never clobbered).
    Returns rows inserted."""
    count = await session.scalar(select(func.count(ServiceRecordRow.id)))
    if count:
        return 0
    now = datetime.now()
    inserted = 0
    for group in manifest.groups:
        await ensure_project(session, key=group.name)
        for svc in group.services:
            session.add(ServiceRecordRow(
                project=group.name,
                group_name=group.name,
                name=svc.name,
                repo_url=svc.repo_url,
                ref=svc.ref,
                path_in_repo=svc.path_in_repo,
                language=svc.language,
                framework=svc.framework,
                service_type=_service_type_value(svc),
                internal_url=svc.internal_url,
                dast_target_url=svc.dast_target_url,
                enabled=True,
                created_at=now,
                updated_at=now,
            ))
            inserted += 1
    return inserted


async def build_manifest_from_db(
    session: AsyncSession,
) -> ServiceGroupManifest:
    """Assemble the runtime manifest from enabled services of enabled
    projects, grouped by `group_name`. Each Service carries its project/group."""
    enabled_projects = set((await session.scalars(
        select(ProjectRow.key).where(ProjectRow.enabled.is_(True))
    )).all())
    rows = (await session.scalars(
        select(ServiceRecordRow)
        .where(ServiceRecordRow.enabled.is_(True))
        .order_by(ServiceRecordRow.project, ServiceRecordRow.group_name,
                  ServiceRecordRow.name)
    )).all()

    # group_name → list[Service] (across enabled projects)
    groups: dict[str, list[Service]] = {}
    for r in rows:
        if r.project not in enabled_projects:
            continue
        groups.setdefault(r.group_name, []).append(_row_to_service(r))

    return ServiceGroupManifest(groups=[
        ServiceGroup(name=gname, services=svcs)
        for gname, svcs in groups.items()
    ])


def _row_to_service(r: ServiceRecordRow) -> Service:
    return Service(
        name=r.name,
        repo_url=r.repo_url,
        ref=r.ref,
        path_in_repo=r.path_in_repo,
        language=r.language,
        framework=r.framework,
        service_type=r.service_type,   # pydantic coerces str → ServiceType
        internal_url=r.internal_url,
        dast_target_url=r.dast_target_url,
        project=r.project,
        group=r.group_name,
    )


def _service_type_value(svc: Service) -> str:
    st = svc.service_type
    return st.value if hasattr(st, "value") else str(st)
