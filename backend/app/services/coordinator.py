"""ScanCoordinator — schedules per-service scans with dedup + supersession rules.

See docs/adr/0008-scan-task-supersession-and-dedup.md for the design.
"""
import asyncio
import logging
import uuid
from datetime import datetime
from typing import Protocol, runtime_checkable

from app.models import ScanStatus, ScanTask, ServiceChange

logger = logging.getLogger(__name__)


@runtime_checkable
class ScannerFn(Protocol):
    """A callable that scans one ServiceChange. Passed into ScanCoordinator.

    Contract:
      - MUST be async (`async def __call__`).
      - MUST handle asyncio.CancelledError gracefully:
            * release subprocesses it started (semgrep, codeql, etc.)
            * delete temporary files it created
            * close GitLab API clients / HTTP connections
            * re-raise CancelledError (don't swallow it)
      - SHOULD finish promptly after cancellation.
      - MAY raise any other Exception; coordinator records as FAILED.
    """

    async def __call__(self, sc: ServiceChange) -> None: ...


class ScanCoordinator:
    """Coordinates scan task lifecycle, per ServiceChange."""

    def __init__(self, scanner: ScannerFn) -> None:
        self._scanner = scanner
        self._active_by_key: dict[str, asyncio.Task[None]] = {}
        self._record_by_key: dict[str, ScanTask] = {}
        self._seen_dedup: set[str] = set()
        self._history: list[ScanTask] = []
        self._all_async_tasks: list[asyncio.Task[None]] = []
        self._lock = asyncio.Lock()

    async def submit(self, sc: ServiceChange) -> ScanTask:
        """Accept a new ServiceChange. Returns the ScanTask (deduped or scheduled)."""
        async with self._lock:
            # 1. Dedup check
            if sc.dedup_key in self._seen_dedup:
                task = ScanTask(
                    task_id=str(uuid.uuid4()),
                    service_change=sc,
                    status=ScanStatus.DEDUPED,
                    finished_at=datetime.now(),
                )
                self._history.append(task)
                logger.info("service change deduped: %s", sc.dedup_key)
                return task

            self._seen_dedup.add(sc.dedup_key)

            task = ScanTask(
                task_id=str(uuid.uuid4()),
                service_change=sc,
                status=ScanStatus.QUEUED,
            )
            self._history.append(task)

            # 2. Supersession (skipped if key is None, e.g. main push)
            key = sc.supersession_key
            if key is not None:
                existing_task = self._active_by_key.get(key)
                existing_record = self._record_by_key.get(key)
                if (
                    existing_task is not None
                    and not existing_task.done()
                    and existing_record is not None
                ):
                    logger.info(
                        "superseding %s by new SHA %s", key, sc.event.after_sha
                    )
                    existing_task.cancel()

                self._record_by_key[key] = task

            # 3. Spawn the work. We add a done_callback to repair the task's
            # status in the corner case where the asyncio.Task gets cancelled
            # before `_run` reaches its first await — in that case the
            # try/except inside `_run` never runs, and `task.status` would
            # stay at QUEUED otherwise.
            async_task = asyncio.create_task(self._run(task))
            async_task.add_done_callback(_make_finalizer(task))
            self._all_async_tasks.append(async_task)
            if key is not None:
                self._active_by_key[key] = async_task

        return task

    async def _run(self, task: ScanTask) -> None:
        task.status = ScanStatus.RUNNING
        task.started_at = datetime.now()
        try:
            await self._scanner(task.service_change)
            task.status = ScanStatus.COMPLETED
        except asyncio.CancelledError:
            task.status = ScanStatus.CANCELLED
            raise
        except Exception as exc:
            task.status = ScanStatus.FAILED
            task.error = repr(exc)
            logger.exception("scan task %s failed", task.task_id)
        finally:
            task.finished_at = datetime.now()

    async def wait_all(self) -> None:
        if not self._all_async_tasks:
            return
        await asyncio.gather(*self._all_async_tasks, return_exceptions=True)

    def get_history(self) -> list[ScanTask]:
        return list(self._history)


def _make_finalizer(record: ScanTask):
    """Done-callback that repairs `record.status` if the asyncio.Task was
    cancelled before `_run` had a chance to enter its try/except."""

    def _finalize(async_task: asyncio.Task[None]) -> None:
        if async_task.cancelled() and record.status == ScanStatus.QUEUED:
            record.status = ScanStatus.CANCELLED
            record.finished_at = datetime.now()

    return _finalize
