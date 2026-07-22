"""Cross-service call chain resolver — ADR-0015 §6.

When an interface in service A calls a Feign client (e.g.
`TenantClient.listEnableTenant()`), the code on disk in service A
references the Feign client interface but DOESN'T contain the
implementation — that lives in service B (the Feign target).

This module bridges that gap:

  - Given assembled scope code for an interface in service A,
  - Find Feign client interface references in the code,
  - Join `service_feign_interfaces` + `service_interfaces` to identify
    the matching handler in service B,
  - Return those target interfaces so the AIEngine can include their
    handler code as additional scope.

The result is per-interface AI scope spans BOTH services along Feign
boundaries. Multi-step cross-service attack chains become visible.

Phase 1 limitations (intentional, documented):
  - Single-hop only: A → B, no recursion into B's further calls.
  - Detection is regex / substring-based on interface short names.
    Misses dynamic / reflection-based Feign usage.
  - Path matching is by exact path; templated paths (`/tenant/{id}`)
    won't match unless both sides have identical template syntax.

Future: replace substring detection with CodeQL call-graph edges that
already include cross-class method resolution.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models import (
    ServiceFeignInterfaceRow,
    ServiceFeignMethodRow,
    ServiceInterfaceRow,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CrossServiceTarget:
    """One identified cross-service call edge.

    Carries enough info for the AIEngine to build a scope for the target
    interface and to label the resulting findings with provenance.
    """

    source_service: str          # the service whose code makes the call
    target_service: str          # the service receiving the call
    target_interface: ServiceInterfaceRow
    via_feign_interface: str     # FQN of the Feign client interface in source code
    via_method: str              # method name on the Feign interface


class CrossServiceResolver:
    """Identifies cross-service Feign edges from a code bundle."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        max_targets_per_scope: int = 5,
    ) -> None:
        self._sessions = session_factory
        self._max_targets = max_targets_per_scope

    async def resolve(
        self,
        *,
        code: str,
        current_service: str,
        project: str = "default",
    ) -> list[CrossServiceTarget]:
        """Search `code` for known Feign client references; return targets.

        Targets are deduped by (target_service, target_interface.id) so
        if the same downstream interface is called from multiple places
        in the bundle, it appears once. All lookups are scoped to `project`
        so cross-service resolution never crosses a project boundary
        (FEAT-025 / ADR-0019).
        """
        if not code:
            return []

        async with self._sessions() as session:
            all_feigns, all_methods = await self._load_feign_inventory(
                session, project=project
            )

        # Build index: short_name → [FeignInterfaceRow]. Multiple services
        # might have a class with the same short name; we keep them all
        # and filter via context later.
        by_short_name: dict[str, list[ServiceFeignInterfaceRow]] = {}
        for f in all_feigns:
            short = _short_name(f.interface_fqn)
            if not short:
                continue
            by_short_name.setdefault(short, []).append(f)

        # Index methods by feign interface id
        methods_by_iface: dict[int, list[ServiceFeignMethodRow]] = {}
        for m in all_methods:
            methods_by_iface.setdefault(m.interface_id, []).append(m)

        # Scan the code for `<ShortName>.<method>(` patterns
        targets: dict[tuple[str, int], CrossServiceTarget] = {}
        for short_name, feigns in by_short_name.items():
            for f in feigns:
                # Skip self-calls: don't trigger cross-service to current service
                if f.target_service == current_service:
                    continue
                methods = methods_by_iface.get(f.id, [])
                for method in methods:
                    # Look for `ShortName.methodName(` or `ShortName.methodName ` in code
                    if not _method_call_present(code, short_name, method.handler_method):
                        continue
                    target_iface = await self._lookup_target_interface(
                        target_service=f.target_service,
                        http_method=method.http_method,
                        path=method.path,
                        project=project,
                    )
                    if target_iface is None:
                        logger.debug(
                            "cross-service: matched %s.%s but no target "
                            "interface found in %s for %s %s",
                            short_name, method.handler_method,
                            f.target_service, method.http_method, method.path,
                        )
                        continue
                    key = (f.target_service or "", target_iface.id)
                    if key in targets:
                        continue
                    targets[key] = CrossServiceTarget(
                        source_service=current_service,
                        target_service=f.target_service or "",
                        target_interface=target_iface,
                        via_feign_interface=f.interface_fqn,
                        via_method=method.handler_method,
                    )
                    if len(targets) >= self._max_targets:
                        logger.info(
                            "cross-service: capped at %d targets for "
                            "service=%s (scope size limit)",
                            self._max_targets, current_service,
                        )
                        return list(targets.values())

        return list(targets.values())

    # ── internals ────────────────────────────────────────────────

    async def _load_feign_inventory(
        self, session: AsyncSession, *, project: str = "default",
    ) -> tuple[list[ServiceFeignInterfaceRow], list[ServiceFeignMethodRow]]:
        feigns = (await session.scalars(
            select(ServiceFeignInterfaceRow)
            .where(ServiceFeignInterfaceRow.project == project)
        )).all()
        methods = (await session.scalars(
            select(ServiceFeignMethodRow)
        )).all()
        return list(feigns), list(methods)

    async def _lookup_target_interface(
        self,
        *,
        target_service: str | None,
        http_method: str,
        path: str,
        project: str = "default",
    ) -> ServiceInterfaceRow | None:
        if not target_service:
            return None
        async with self._sessions() as session:
            stmt = select(ServiceInterfaceRow).where(
                ServiceInterfaceRow.service_name == target_service,
                ServiceInterfaceRow.project == project,
                ServiceInterfaceRow.http_method == http_method,
                ServiceInterfaceRow.path == path,
            )
            return (await session.scalars(stmt)).first()


# ── helpers ──────────────────────────────────────────────────────────


def _short_name(fqn: str) -> str:
    """Return last segment of a Java FQN (e.g. com.x.y.Foo → 'Foo')."""
    if not fqn:
        return ""
    return fqn.rsplit(".", 1)[-1]


def _method_call_present(code: str, short_name: str, method: str) -> bool:
    """Cheap heuristic: search for Feign-style method calls in code.

    Java convention is:
        TenantClient tenantClient = ...;
        tenantClient.someMethod(...);

    So we look for two patterns:
      1. `\\bClassName.method(`    — direct static / unqualified call
      2. `\\bvarName.method(`      — varName = camelCase of ClassName

    Word boundary on both leading identifiers prevents `myTenantClient`
    from matching `tenantClient`.
    """
    if not short_name or not method:
        return False
    # Convention: variable name is the class name with the first letter lowercased.
    var_name = short_name[0].lower() + short_name[1:]
    method_esc = re.escape(method)
    patterns = [
        rf"\b{re.escape(short_name)}\.{method_esc}\s*\(",
        rf"\b{re.escape(var_name)}\.{method_esc}\s*\(",
    ]
    return any(re.search(p, code) for p in patterns)
