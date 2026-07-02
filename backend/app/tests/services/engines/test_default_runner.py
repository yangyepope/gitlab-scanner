"""Regression test for `default_runner` process-group cleanup.

Bug history (caught on the first SMK-3 smoke run):
  CodeQL ships as a shell script that forks a JVM. When the engine's
  per-call timeout fired, the OLD `default_runner` did `proc.kill()`,
  which only SIGKILLed the shell wrapper. The JVM child got re-parented
  to PID 1 (tini in containers) and kept consuming CPU/RAM. Same
  pattern would have leaked SpotBugs (shell → java) and OWASP
  Dependency-Check (shell → java).

The fix (PGID + `os.killpg`) is verified here by:
  - spawning `sh -c 'sleep 30 & wait'` — a shell that forks a long-lived
    background child, mirroring the JVM pattern.
  - timing out via the runner's 0.3s budget.
  - asserting the CHILD pid (not just the shell) is dead within a short
    window after the timeout.
"""
from __future__ import annotations

import asyncio
import os
import signal
import time

import pytest

from app.services.engines._base import default_runner


def _pid_alive(pid: int) -> bool:
    """True iff the given pid still exists. `os.kill(pid, 0)` raises
    ProcessLookupError when the process is gone, EPERM on permission
    issues (treat as 'alive but inaccessible')."""
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


async def test_default_runner_kills_descendants_on_timeout(tmp_path) -> None:
    """Shell forks a child; timeout must take both down via PGID."""
    pid_file = tmp_path / "child.pid"
    # Spawn a long sleeper as a background child, write its pid to a
    # file so the test can verify it actually dies. The trailing `wait`
    # keeps the shell alive while the child sleeps — without it, the
    # shell would exit on its own before the timeout fires and we
    # wouldn't be testing the timeout path.
    argv = [
        "sh", "-c",
        f"sleep 30 & echo $! > {pid_file}; wait",
    ]

    with pytest.raises(asyncio.TimeoutError):
        await default_runner(argv, timeout=0.3)

    # The runner returned with TimeoutError. The shell wrapper should
    # be dead (the runner waits for it). The child sleeper is what the
    # OLD impl would have leaked.
    assert pid_file.exists(), "child never started — test setup wrong"
    child_pid = int(pid_file.read_text().strip())

    # Give the OS a brief grace window to deliver the SIGKILL to the
    # child via the process group. 1 second is generous.
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        if not _pid_alive(child_pid):
            break
        await asyncio.sleep(0.05)

    assert not _pid_alive(child_pid), (
        f"child pid {child_pid} survived after default_runner timeout — "
        "process-group cleanup regressed (see app/services/engines/_base.py)"
    )


async def test_default_runner_normal_exit_unchanged() -> None:
    """Sanity: non-timeout path still returns the expected RunnerResult."""
    result = await default_runner(["echo", "hello"], timeout=5.0)
    assert result.returncode == 0
    assert result.stdout.strip() == b"hello"


async def test_default_runner_nonzero_exit_unchanged() -> None:
    """Non-zero exit is returned, not raised."""
    result = await default_runner(["sh", "-c", "exit 7"], timeout=5.0)
    assert result.returncode == 7
