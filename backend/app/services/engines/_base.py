"""Shared engine abstractions — subprocess runner + result envelope.

All subprocess-based scan engines (Semgrep, Trivy, Trufflehog, SpotBugs,
etc.) share the same shape:

  - Inject a `SubprocessRunner` callable so tests stub the subprocess
  - Bound by timeout — engines never run forever
  - Return a `ScanResult` envelope with status flag + findings
  - Never raise — orchestrator branches on `.status`

This module is the common ground. New engines should import from here
rather than from a sibling engine module.
"""
from __future__ import annotations

import asyncio
import logging
import os
import signal
from dataclasses import dataclass
from typing import Awaitable, Callable, Literal

logger = logging.getLogger(__name__)


@dataclass
class RunnerResult:
    """Output of running a subprocess — abstracted so tests can stub it."""

    stdout: bytes
    stderr: bytes
    returncode: int


# A SubprocessRunner takes (argv, timeout_seconds) and returns RunnerResult.
# Production uses `default_runner`; tests pass a stub.
SubprocessRunner = Callable[[list[str], float], Awaitable[RunnerResult]]


async def default_runner(
    argv: list[str], timeout: float, env: dict[str, str] | None = None,
) -> RunnerResult:
    """Real subprocess invocation. Raises only on TimeoutError.

    Process-group isolation
    -----------------------
    Several wrapped tools (codeql, spotbugs, dependency-check) are shell
    scripts that fork a JVM. On timeout, `proc.kill()` would only SIGKILL
    the shell — the JVM child becomes an orphan reparented to PID 1 and
    keeps consuming CPU/RAM until it finishes on its own (caught this
    on the first real smoke run: a CodeQL JVM still running 10+ minutes
    after the engine reported timeout).

    Fix: launch with `start_new_session=True` so the subprocess becomes
    the leader of its own process group, then `os.killpg(pgid, SIGKILL)`
    on timeout to take down every descendant.

    Env: pass `env={"X": "Y", ...}` to override the subprocess environment
    (must be FULL env; engines should merge with `os.environ` if they
    only want to add vars). Defaults to inheriting the parent env.
    """
    kwargs: dict = {
        "stdout": asyncio.subprocess.PIPE,
        "stderr": asyncio.subprocess.PIPE,
        "start_new_session": True,
    }
    if env is not None:
        kwargs["env"] = env
    proc = await asyncio.create_subprocess_exec(*argv, **kwargs)
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=timeout
        )
    except asyncio.TimeoutError:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            # Race: the group already exited between the wait_for raise
            # and our killpg. Nothing to clean up.
            pass
        await proc.wait()
        raise
    return RunnerResult(
        stdout=stdout, stderr=stderr, returncode=proc.returncode or 0,
    )


ScanStatus = Literal["ok", "skipped", "timeout", "engine_error"]


@dataclass
class ScanResult:
    """Engine outcome — used by the orchestrator to branch on per-engine state.

    `findings` is typed loosely (importing FindingInput would create a
    cycle); concrete engines populate it with `list[FindingInput]`.
    """

    status: ScanStatus
    findings: list  # list[FindingInput]
    message: str = ""
