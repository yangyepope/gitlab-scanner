"""Concrete pipeline stages — roadmap A2/A3.

Thin adapters that let the existing engines (A2) and pre-scan steps (A3)
run under the `Stage` protocol without changing their own code. A4 wires
these into a declarative pipeline; until then they are additive and
unused by RealScanner.

`EngineStage` (A2): wraps a `ScanEngine`, delegating to `.scan(...)` and
accumulating its findings onto `ScanContext.findings_so_far`. Engines
already self-skip on missing binaries (returning status="skipped"), so
the adapter maps their `ScanResult.status` straight through; timeout /
engine_error become a non-fatal stage `error` (matching today's isolate-
and-continue behavior — one engine failing never aborts the scan).
"""
from __future__ import annotations

from typing import Protocol

from .pipeline import ScanContext, StageResult

# ScanResult.status → StageResult.status. Anything not listed (timeout,
# engine_error) is a non-fatal stage error.
_ENGINE_STATUS_MAP = {"ok": "ok", "skipped": "skipped"}


class _ScanEngineLike(Protocol):
    async def scan(self, code_root, *, service_name: str, sha=None, **kw): ...


class EngineStage:
    """Adapt a `ScanEngine` to the pipeline `Stage` protocol."""

    def __init__(self, engine: _ScanEngineLike, name: str) -> None:
        self.name = name
        self._engine = engine

    def is_available(self, ctx: ScanContext) -> bool:
        # Engines need the fetched source tree; without it there's nothing
        # to scan (the engine itself would also no-op). Gate here so the
        # stage records `skipped` rather than running a doomed engine.
        return ctx.code_root is not None

    async def run(self, ctx: ScanContext) -> StageResult:
        result = await self._engine.scan(
            ctx.code_root, service_name=ctx.service_name, sha=ctx.sha,
        )
        ctx.findings_so_far.extend(result.findings or [])
        status = _ENGINE_STATUS_MAP.get(result.status, "error")
        return StageResult(status=status, message=result.message)
