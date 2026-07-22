"""Docker-run infrastructure for containerized DAST engines (FEAT-036).

Heavy DAST tools (ZAP, sqlmap, ...) run as *sibling* containers launched
through the docker.sock the scanner mounts, rather than as in-image binaries
(nuclei is a single Go binary, so it stays in-image — see nuclei.py). This
module is the shared launch primitive those engines build on.

Two things this handles that a plain subprocess can't:

  1. Orphan cleanup. Killing the `docker run` *client* on timeout does NOT
     stop the container it started. We give every run a deterministic
     `--name` and, on timeout, `docker rm -f <name>` to take the container
     down — otherwise a timed-out ZAP keeps hammering the target.

  2. Sibling volume sharing. Sibling containers can't bind-mount each other's
     filesystems, so tools write their report to a shared *named volume*
     (DAST_WORK_VOLUME) mounted in both the scanner (at DAST_WORK_DIR) and
     the DAST container (at its workdir). `build_docker_run_argv` wires the
     `-v` and `--network` flags consistently.
"""
from __future__ import annotations

import asyncio
import logging
import os
import signal

from app.core.config import settings
from app.services.engines._base import RunnerResult

logger = logging.getLogger(__name__)


def build_docker_run_argv(
    *,
    image: str,
    container_name: str,
    command: list[str],
    workdir_mount: str,
    network: str | None = None,
    docker_binary: str | None = None,
) -> list[str]:
    """Assemble a `docker run` argv for a DAST tool container.

    - `--rm`: clean up the container on normal exit.
    - `--name`: deterministic so a timeout can `docker rm -f` it.
    - `-v <DAST_WORK_VOLUME>:<workdir_mount>`: shared report volume.
    - `--network`: join the scanner's network so an internal target is
      reachable by service name (empty → docker default bridge).
    """
    argv = [
        docker_binary or settings.DAST_DOCKER_BINARY,
        "run", "--rm",
        "--name", container_name,
        "-v", f"{settings.DAST_WORK_VOLUME}:{workdir_mount}",
    ]
    net = network if network is not None else settings.DAST_DOCKER_NETWORK
    if net:
        argv += ["--network", net]
    argv.append(image)
    argv += command
    return argv


async def run_dast_container(
    argv: list[str],
    timeout: float,
    *,
    container_name: str,
    docker_binary: str | None = None,
) -> RunnerResult:
    """Run a `docker run ...` argv, force-removing the container on timeout.

    Mirrors engines._base.default_runner (process-group isolation) but adds
    the docker-specific orphan cleanup: on timeout we `docker rm -f` the
    named container so it doesn't outlive the client we just killed.
    """
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=timeout
        )
    except asyncio.TimeoutError:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        await proc.wait()
        await _force_remove(container_name, docker_binary)
        raise
    return RunnerResult(
        stdout=stdout, stderr=stderr, returncode=proc.returncode or 0,
    )


async def _force_remove(container_name: str, docker_binary: str | None) -> None:
    """Best-effort `docker rm -f <name>` — the container may already be gone
    (--rm on a clean exit) so a failure here is expected and logged, not raised."""
    binary = docker_binary or settings.DAST_DOCKER_BINARY
    try:
        proc = await asyncio.create_subprocess_exec(
            binary, "rm", "-f", container_name,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await asyncio.wait_for(proc.wait(), timeout=30)
        logger.info("dast: force-removed timed-out container %s", container_name)
    except Exception as exc:
        logger.warning(
            "dast: could not force-remove container %s: %s", container_name, exc,
        )
