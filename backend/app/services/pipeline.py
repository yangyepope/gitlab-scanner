"""Pipeline primitives — roadmap A1 (componentization cornerstone).

Introduces the three shapes the componentized scanner is built from:

  - `ScanContext`  — the mutable object handed from stage to stage
  - `Stage`        — Protocol every pipeline step implements
  - `Pipeline`     — sequential / parallel driver over stages

A1 is deliberately wiring-free: RealScanner does NOT run through this yet.
A2 wraps the 7 engines as stages, A3 wraps the 4 pre-scan steps, A4 adds
the pipeline.yml loader — each a separate PR (see
docs/architecture/roadmap-componentize-prompt-engines.md §A.3).

Semantics (matching today's hardcoded flow so A2/A3 are pure adapters):

  - Steps run in declaration order; a step is either one Stage or a
    parallel group (list of Stages, gathered concurrently).
  - `is_available(ctx) == False` → stage is recorded `skipped`, not run —
    same contract as the engines' `*_OPTIONAL` degradation.
  - A raising stage is recorded `error` and the pipeline CONTINUES —
    engines already soft-fail individually; hard-fail steps (e.g. source
    fetch) surface via `StageResult.fatal`, which stops the run.
  - `asyncio.CancelledError` always propagates (supersession cancels the
    whole scan) — it is never swallowed into an error result.
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from app.models import ServiceChange

logger = logging.getLogger(__name__)

StageStatus = Literal["ok", "skipped", "error"]


@dataclass
class ScanContext:
    """Mutable state threaded through the pipeline.

    Stages communicate exclusively through this object: earlier stages
    populate fields (code_root after fetch, interfaces after extract...),
    later stages read them. `metadata` is the extension point — stages
    stash anything cross-cutting there under their own name, so adding a
    stage never means changing this dataclass.
    """

    sc: ServiceChange
    code_root: Path | None = None
    findings_so_far: list[Any] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def service_name(self) -> str:
        return self.sc.service.name

    @property
    def sha(self) -> str:
        return self.sc.event.after_sha


@dataclass(frozen=True)
class StageResult:
    """Outcome of one stage run.

    `fatal=True` marks the failure as scan-fatal: the pipeline stops after
    this step (source fetch failing means nothing downstream can run).
    Plain `error` results do NOT stop the run — that matches the engines'
    isolate-and-continue behavior today.
    """

    status: StageStatus
    message: str = ""
    fatal: bool = False


@runtime_checkable
class Stage(Protocol):
    """One pipeline step — the unit A2/A3 adapt engines & pre-scan into."""

    name: str

    async def run(self, ctx: ScanContext) -> StageResult: ...

    def is_available(self, ctx: ScanContext) -> bool: ...


# A step is a single stage or a parallel group of stages.


class PipelineConfigError(Exception):
    """Invalid pipeline shape — raised at construction, never mid-scan."""


class Pipeline:
    """Sequential driver over steps; a list step runs its stages in parallel.

    Construction validates shape (duplicate / empty names fail fast — the
    A.4 acceptance rule is config errors surface at startup, not scan time).
    """

    def __init__(self, steps: list["Stage | list[Stage]"]) -> None:
        self._steps = list(steps)
        seen: set[str] = set()
        for stage in self._iter_stages():
            name = getattr(stage, "name", "")
            if not name:
                raise PipelineConfigError(f"stage {stage!r} has an empty name")
            if name in seen:
                raise PipelineConfigError(f"duplicate stage name: {name!r}")
            seen.add(name)

    def _iter_stages(self):
        for step in self._steps:
            if isinstance(step, list):
                yield from step
            else:
                yield step

    async def run(self, ctx: ScanContext) -> dict[str, StageResult]:
        """Run all steps; returns per-stage results keyed by stage name.

        Stops early only when a stage reports `fatal=True`. Cancellation
        propagates immediately.
        """
        results: dict[str, StageResult] = {}
        for step in self._steps:
            if isinstance(step, list):
                group = await asyncio.gather(
                    *(self._run_one(s, ctx) for s in step)
                )
                for stage, result in zip(step, group):
                    results[stage.name] = result
            else:
                results[step.name] = await self._run_one(step, ctx)

            if any(
                r.fatal for r in results.values()
            ):
                logger.warning(
                    "pipeline: fatal stage failure — stopping run "
                    "(completed: %s)", ", ".join(results),
                )
                break
        return results

    @staticmethod
    async def _run_one(stage: Stage, ctx: ScanContext) -> StageResult:
        try:
            if not stage.is_available(ctx):
                return StageResult(status="skipped", message="unavailable")
        except Exception as exc:  # availability probe must not kill the run
            logger.exception("pipeline: is_available raised for %s", stage.name)
            return StageResult(status="error", message=f"is_available: {exc}")

        try:
            return await stage.run(ctx)
        except asyncio.CancelledError:
            raise  # supersession — never swallow
        except Exception as exc:
            logger.exception("pipeline: stage %s raised", stage.name)
            return StageResult(status="error", message=str(exc))
