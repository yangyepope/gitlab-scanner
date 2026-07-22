"""Tests for the containerized-DAST docker runner (FEAT-036)."""
from __future__ import annotations

import asyncio

import pytest

from app.core.config import settings
from app.services.dast import docker as dast_docker
from app.services.dast.docker import build_docker_run_argv, run_dast_container


@pytest.fixture(autouse=True)
def _cfg(monkeypatch):
    monkeypatch.setattr(settings, "DAST_DOCKER_BINARY", "docker")
    monkeypatch.setattr(settings, "DAST_WORK_VOLUME", "vol")
    monkeypatch.setattr(settings, "DAST_DOCKER_NETWORK", "")


def test_argv_basics():
    argv = build_docker_run_argv(
        image="img:tag", container_name="c1",
        command=["tool", "-t", "http://x"], workdir_mount="/wrk",
    )
    assert argv[:2] == ["docker", "run"]
    assert "--rm" in argv
    assert "c1" in argv
    assert "-v" in argv and "vol:/wrk" in argv
    # image precedes the command
    assert argv.index("img:tag") < argv.index("tool")
    assert "--network" not in argv   # empty network → omitted


def test_argv_includes_network(monkeypatch):
    monkeypatch.setattr(settings, "DAST_DOCKER_NETWORK", "gls_net")
    argv = build_docker_run_argv(
        image="img", container_name="c", command=["t"], workdir_mount="/wrk",
    )
    assert "--network" in argv and "gls_net" in argv


async def test_timeout_force_removes_container(monkeypatch):
    """On timeout the runner must kill the client AND docker-rm the
    container (killing `docker run` alone leaves the container running)."""
    removed: list[str] = []

    async def fake_force_remove(name, binary):
        removed.append(name)

    class _HangProc:
        pid = 424242

        async def communicate(self):
            await asyncio.sleep(10)   # exceeds timeout

        async def wait(self):
            return 0

    async def fake_exec(*a, **k):
        return _HangProc()

    monkeypatch.setattr(dast_docker, "_force_remove", fake_force_remove)
    monkeypatch.setattr(dast_docker.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(dast_docker.os, "killpg", lambda *a: None)

    with pytest.raises(asyncio.TimeoutError):
        await run_dast_container(
            ["docker", "run", "x"], timeout=0.05, container_name="c-timeout",
        )
    assert removed == ["c-timeout"]
