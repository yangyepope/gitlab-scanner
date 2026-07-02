"""Tests for JavaBuildRunner — auto-detect + subprocess invocation + caching."""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from app.services.engines._base import RunnerResult
from app.services.engines.java_build import (
    BuildLayout,
    JavaBuildRunner,
    _detect_tool,
)


# ── helpers ──────────────────────────────────────────────────────────


def _write(root: Path, rel: str, content: str = "") -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


def _make_runner(*, write_classes: bool = True, returncode: int = 0):
    """Stub runner that emulates a compile: creates the target classes dir."""
    calls: list[list[str]] = []

    async def runner(argv: list[str], timeout: float, env: dict | None = None) -> RunnerResult:
        calls.append(argv)
        if returncode == 0 and write_classes:
            # The build runner expects target/classes (mvn) or build/classes/java/main (gradle)
            # to exist after a successful compile. We use the -f / -p flag to know which root.
            project_root: Path | None = None
            for i, a in enumerate(argv):
                if a == "-f" and i + 1 < len(argv):
                    project_root = Path(argv[i + 1]).parent
                elif a == "-p" and i + 1 < len(argv):
                    project_root = Path(argv[i + 1])
            if project_root is not None:
                if "mvn" in argv[0] or argv[0].endswith("/mvn"):
                    (project_root / "target/classes").mkdir(
                        parents=True, exist_ok=True
                    )
                else:
                    (project_root / "build/classes/java/main").mkdir(
                        parents=True, exist_ok=True
                    )
        return RunnerResult(stdout=b"", stderr=b"", returncode=returncode)

    return runner, calls


# ── detect_tool ──────────────────────────────────────────────────────


def test_detect_maven(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "<project/>")
    assert _detect_tool(tmp_path) == "maven"


def test_detect_gradle(tmp_path: Path) -> None:
    _write(tmp_path, "build.gradle", "")
    assert _detect_tool(tmp_path) == "gradle"


def test_detect_gradle_kotlin_dsl(tmp_path: Path) -> None:
    _write(tmp_path, "build.gradle.kts", "")
    assert _detect_tool(tmp_path) == "gradle"


def test_detect_none(tmp_path: Path) -> None:
    _write(tmp_path, "X.java", "")
    assert _detect_tool(tmp_path) is None


# ── ensure (full flow) ──────────────────────────────────────────────


async def test_ensure_skips_when_no_build_file(tmp_path: Path) -> None:
    runner, calls = _make_runner()
    b = JavaBuildRunner(runner=runner)
    assert await b.ensure(tmp_path) is None
    assert calls == []   # no compile attempt


async def test_ensure_maven_success(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "<project/>")
    runner, calls = _make_runner()
    b = JavaBuildRunner(runner=runner)
    layout = await b.ensure(tmp_path)
    assert layout is not None
    assert layout.tool == "maven"
    assert layout.classes_dir.name == "classes"
    assert layout.classes_dir.parent.name == "target"
    assert len(calls) == 1
    assert calls[0][0].endswith("mvn")
    assert "-DskipTests" in calls[0]


async def test_ensure_gradle_success(tmp_path: Path) -> None:
    _write(tmp_path, "build.gradle", "")
    runner, calls = _make_runner()
    b = JavaBuildRunner(runner=runner)
    layout = await b.ensure(tmp_path)
    assert layout is not None
    assert layout.tool == "gradle"
    assert "java/main" in layout.classes_dir.as_posix()
    assert len(calls) == 1
    assert "--no-daemon" in calls[0]


async def test_ensure_uses_gradlew_when_present(tmp_path: Path) -> None:
    _write(tmp_path, "build.gradle", "")
    wrapper = _write(tmp_path, "gradlew", "#!/bin/sh\n")
    wrapper.chmod(0o755)
    runner, calls = _make_runner()
    b = JavaBuildRunner(runner=runner)
    await b.ensure(tmp_path)
    # First arg should be the wrapper path, not the system gradle.
    assert calls[0][0].endswith("gradlew")


async def test_ensure_returns_none_on_compile_failure(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "<project/>")
    runner, _ = _make_runner(returncode=1, write_classes=False)
    b = JavaBuildRunner(runner=runner)
    assert await b.ensure(tmp_path) is None


async def test_ensure_returns_none_on_missing_binary(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "<project/>")

    async def boom(argv, timeout, env=None):
        raise FileNotFoundError("mvn not on PATH")

    b = JavaBuildRunner(runner=boom, optional=True)
    assert await b.ensure(tmp_path) is None


async def test_ensure_returns_none_on_timeout(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "<project/>")

    async def slow(argv, timeout, env=None):
        raise asyncio.TimeoutError()

    b = JavaBuildRunner(runner=slow)
    assert await b.ensure(tmp_path) is None


async def test_ensure_reuses_existing_classes(tmp_path: Path) -> None:
    _write(tmp_path, "pom.xml", "<project/>")
    # Pre-create the classes dir → builder should skip the compile.
    (tmp_path / "target/classes").mkdir(parents=True)
    runner, calls = _make_runner()
    b = JavaBuildRunner(runner=runner)
    layout = await b.ensure(tmp_path)
    assert layout is not None
    assert calls == []   # cached, no compile invoked


async def test_ensure_serializes_concurrent_calls(tmp_path: Path) -> None:
    """Two coroutines calling ensure() at the same time → only ONE compile."""
    _write(tmp_path, "pom.xml", "<project/>")
    compile_count = 0

    async def runner(argv, timeout, env=None):
        nonlocal compile_count
        await asyncio.sleep(0.01)
        compile_count += 1
        # Emulate the success path
        for i, a in enumerate(argv):
            if a == "-f" and i + 1 < len(argv):
                (Path(argv[i + 1]).parent / "target/classes").mkdir(
                    parents=True, exist_ok=True
                )
        return RunnerResult(stdout=b"", stderr=b"", returncode=0)

    b = JavaBuildRunner(runner=runner)
    await asyncio.gather(*[b.ensure(tmp_path) for _ in range(5)])
    assert compile_count == 1


async def test_ensure_success_but_no_classes_dir(tmp_path: Path) -> None:
    """Build returned 0 but classes dir is missing → defensive return None."""
    _write(tmp_path, "pom.xml", "<project/>")
    runner, _ = _make_runner(write_classes=False)
    b = JavaBuildRunner(runner=runner)
    assert await b.ensure(tmp_path) is None
