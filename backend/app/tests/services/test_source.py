"""Tests for SourceProvider.

Strategy:
  - Use httpx.MockTransport to fake GitLab archive responses
  - Build small in-memory tar.gz fixtures
  - Use tmp_path for the cache_dir so tests don't touch /var/cache
  - pytest's monkeypatch fixture for clean per-test patching of httpx.AsyncClient
"""
from __future__ import annotations

import asyncio
import io
import tarfile
from pathlib import Path

import httpx
import pytest

import app.services.source as src_module
from app.models import ChangeEvent, Service, ServiceChange
from app.services.source import (
    AuthenticationError,
    NotFoundError,
    PathEscapeError,
    RepoTooLargeError,
    SourceProvider,
    READY_SENTINEL,
)


# ── Fixtures: tarball builders ────────────────────────────────────────


def make_tar_gz(files: dict[str, bytes], top_dir: str = "project-abc1234") -> bytes:
    """In-memory tar.gz mimicking GitLab's archive layout (top-level dir)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for relpath, content in files.items():
            data = io.BytesIO(content)
            info = tarfile.TarInfo(name=f"{top_dir}/{relpath}")
            info.size = len(content)
            tar.addfile(info, data)
    return buf.getvalue()


def make_malicious_tar_gz() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = io.BytesIO(b"haha")
        info = tarfile.TarInfo(name="../../escaped.txt")
        info.size = 4
        tar.addfile(info, data)
    return buf.getvalue()


# ── Fixtures: monkeypatched HTTP transport ────────────────────────────


@pytest.fixture
def install_transport(monkeypatch):
    """Install an httpx MockTransport. Automatically undone after test.

    Usage:
        install_transport(httpx.MockTransport(handler_fn))
    """
    # Capture the *real* AsyncClient before any patching.
    real_client_cls = httpx.AsyncClient

    def _install(transport: httpx.MockTransport) -> None:
        def fake_client(*args, **kwargs):
            kwargs["transport"] = transport
            return real_client_cls(*args, **kwargs)

        monkeypatch.setattr(src_module.httpx, "AsyncClient", fake_client)

    return _install


def _provider(tmp_path: Path, max_repo_size_mb: int = 5) -> SourceProvider:
    return SourceProvider(
        cache_dir=tmp_path,
        gitlab_url="https://gitlab.example.test",
        access_token="glpat-test",
        max_concurrent=2,
        pull_timeout=10,
        max_repo_size_mb=max_repo_size_mb,
        disk_free_min_pct=0.0,
    )


def _change(
    *,
    repo: str = "https://gitlab.example.test/grp/sts.git",
    sha: str = "aaa1234567890",
    project_id: int = 99,
    path: str = ".",
) -> ServiceChange:
    return ServiceChange(
        service=Service(name="sts", repo_url=repo, path_in_repo=path),
        scoped_files=[],
        event=ChangeEvent(
            event_type="push",
            project_id=project_id,
            repo_url=repo,
            ref="main",
            after_sha=sha,
            changed_files=[],
            actor="tester",
        ),
    )


# ── Happy path ───────────────────────────────────────────────────────


async def test_fetch_repo_caches_by_sha(tmp_path, install_transport) -> None:
    tar = make_tar_gz({"README.md": b"# hello", "src/A.java": b"class A{}"})
    call_count = [0]

    def handler(request: httpx.Request) -> httpx.Response:
        call_count[0] += 1
        assert request.headers.get("PRIVATE-TOKEN") == "glpat-test"
        return httpx.Response(200, content=tar)

    install_transport(httpx.MockTransport(handler))
    sp = _provider(tmp_path)

    path1 = await sp.fetch_repo(repo_url="r", sha="aaaa", project_id=1)
    assert (path1 / "README.md").read_text() == "# hello"
    assert (path1 / "src/A.java").read_text() == "class A{}"
    assert (path1.parent / READY_SENTINEL).exists()
    assert call_count[0] == 1

    path2 = await sp.fetch_repo(repo_url="r", sha="aaaa", project_id=1)
    assert path2 == path1
    assert call_count[0] == 1


async def test_fetch_service_resolves_path_in_repo(tmp_path, install_transport) -> None:
    tar = make_tar_gz({
        "services/svc-a/A.java": b"// a",
        "services/svc-b/B.java": b"// b",
        "README.md": b"root",
    })
    install_transport(httpx.MockTransport(lambda r: httpx.Response(200, content=tar)))
    sp = _provider(tmp_path)

    sc = _change(path="services/svc-a")
    path = await sp.fetch_service(sc)
    assert path.name == "svc-a"
    assert (path / "A.java").read_text() == "// a"
    assert not (path / "B.java").exists()


async def test_concurrent_fetch_same_sha_dedups(tmp_path, install_transport) -> None:
    tar = make_tar_gz({"a.txt": b"hi"})
    call_count = [0]
    started = asyncio.Event()
    finish = asyncio.Event()

    async def slow_handler(request: httpx.Request) -> httpx.Response:
        call_count[0] += 1
        started.set()
        await finish.wait()
        return httpx.Response(200, content=tar)

    install_transport(httpx.MockTransport(slow_handler))
    sp = _provider(tmp_path)

    tasks = [
        asyncio.create_task(sp.fetch_repo(repo_url="r", sha="bbbb", project_id=1))
        for _ in range(3)
    ]
    await started.wait()
    finish.set()
    results = await asyncio.gather(*tasks)

    assert call_count[0] == 1
    assert all(p == results[0] for p in results)


# ── Error handling ──────────────────────────────────────────────────


async def test_401_raises_authentication_error_no_retry(tmp_path, install_transport) -> None:
    call_count = [0]

    def handler(request: httpx.Request) -> httpx.Response:
        call_count[0] += 1
        return httpx.Response(401, json={"message": "Unauthorized"})

    install_transport(httpx.MockTransport(handler))
    sp = _provider(tmp_path)

    with pytest.raises(AuthenticationError):
        await sp.fetch_repo(repo_url="r", sha="x", project_id=1)
    assert call_count[0] == 1


async def test_404_raises_not_found_no_retry(tmp_path, install_transport) -> None:
    call_count = [0]

    def handler(request: httpx.Request) -> httpx.Response:
        call_count[0] += 1
        return httpx.Response(404)

    install_transport(httpx.MockTransport(handler))
    sp = _provider(tmp_path)

    with pytest.raises(NotFoundError):
        await sp.fetch_repo(repo_url="r", sha="x", project_id=1)
    assert call_count[0] == 1


async def test_429_retries(tmp_path, install_transport) -> None:
    tar = make_tar_gz({"a.txt": b"ok"})
    attempts = [0]

    def handler(request: httpx.Request) -> httpx.Response:
        attempts[0] += 1
        if attempts[0] < 3:
            return httpx.Response(429)
        return httpx.Response(200, content=tar)

    install_transport(httpx.MockTransport(handler))
    sp = _provider(tmp_path)

    path = await sp.fetch_repo(repo_url="r", sha="x", project_id=1)
    assert (path / "a.txt").read_text() == "ok"
    assert attempts[0] == 3


async def test_oversize_archive_rejected(tmp_path, install_transport) -> None:
    # Random bytes don't compress, so the gzipped archive stays > 5 MB
    import os
    big = os.urandom(6 * 1024 * 1024)
    tar = make_tar_gz({"big.bin": big})

    install_transport(httpx.MockTransport(lambda r: httpx.Response(200, content=tar)))
    sp = _provider(tmp_path, max_repo_size_mb=5)

    with pytest.raises(RepoTooLargeError):
        await sp.fetch_repo(repo_url="r", sha="x", project_id=1)

    assert not any(
        ".tmp" in p.name for p in (tmp_path / "repos").rglob("*") if p.exists()
    )


# ── Path safety ─────────────────────────────────────────────────────


async def test_tar_with_path_traversal_rejected(tmp_path, install_transport) -> None:
    tar = make_malicious_tar_gz()
    install_transport(httpx.MockTransport(lambda r: httpx.Response(200, content=tar)))
    sp = _provider(tmp_path)

    with pytest.raises(PathEscapeError):
        await sp.fetch_repo(repo_url="r", sha="x", project_id=1)


async def test_path_in_repo_absolute_rejected(tmp_path, install_transport) -> None:
    tar = make_tar_gz({"a.txt": b"ok"})
    install_transport(httpx.MockTransport(lambda r: httpx.Response(200, content=tar)))
    sp = _provider(tmp_path)

    sc = _change(path="/etc/passwd")
    with pytest.raises(PathEscapeError):
        await sp.fetch_service(sc)


async def test_path_in_repo_dotdot_rejected(tmp_path, install_transport) -> None:
    tar = make_tar_gz({"a.txt": b"ok"})
    install_transport(httpx.MockTransport(lambda r: httpx.Response(200, content=tar)))
    sp = _provider(tmp_path)

    sc = _change(path="../../../../etc")
    with pytest.raises(PathEscapeError):
        await sp.fetch_service(sc)


# ── Cancellation + cleanup ──────────────────────────────────────────


async def test_cancellation_cleans_up_tmp(tmp_path, install_transport) -> None:
    tar = make_tar_gz({"a.txt": b"ok"})
    started = asyncio.Event()
    blocker = asyncio.Event()

    async def slow_handler(request: httpx.Request) -> httpx.Response:
        started.set()
        try:
            await blocker.wait()
        except asyncio.CancelledError:
            raise
        return httpx.Response(200, content=tar)

    install_transport(httpx.MockTransport(slow_handler))
    sp = _provider(tmp_path)

    task = asyncio.create_task(sp.fetch_repo(repo_url="r", sha="x", project_id=1))
    await started.wait()
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass

    leftovers = list((tmp_path / "repos").rglob("*"))
    tmp_files = [p for p in leftovers if ".tmp" in p.name]
    assert tmp_files == []
    ready = list((tmp_path / "repos").rglob(READY_SENTINEL))
    assert ready == []


# ── Orphan cleanup at startup ───────────────────────────────────────


def test_orphan_tmp_cleaned_at_startup(tmp_path) -> None:
    """SourceProvider.__init__ should remove leftover .tmp / unfinished caches."""
    repos = tmp_path / "repos" / "fakehash"
    repos.mkdir(parents=True)
    (repos / "abc.tar.gz.tmp").write_bytes(b"halfdownload")
    (repos / "abc.tmp").mkdir()
    (repos / "abc.tmp" / "x").write_bytes(b"halfextracted")

    (repos / "bbb").mkdir()
    (repos / "bbb" / "stuff").write_bytes(b"data")

    SourceProvider(cache_dir=tmp_path)

    assert not (repos / "abc.tar.gz.tmp").exists()
    assert not (repos / "abc.tmp").exists()
    assert not (repos / "bbb").exists()


# ── resolve_project (admin-trigger GitLab resolution) ────────────────


def _mock_client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_repo_url_to_path_variants() -> None:
    f = src_module._repo_url_to_path
    assert f("http://code.paraview.cn/aigs/middleground/sts.git") == "aigs/middleground/sts"
    assert f("https://host/x.git") == "x"
    assert f("http://host/a/b/") == "a/b"
    assert f("http://host") is None


async def test_resolve_project_no_token_returns_none() -> None:
    # No token → don't even try; caller degrades to cached-sha-only.
    assert await src_module.resolve_project(
        "http://h/g/p.git", "main", access_token="",
    ) == (None, None)


async def test_resolve_project_success() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/repository/commits"):
            assert request.url.params.get("ref_name") == "main"
            return httpx.Response(200, json=[{"id": "abc123"}])
        assert request.headers.get("PRIVATE-TOKEN") == "tok"
        return httpx.Response(200, json={"id": 42})

    async with _mock_client(handler) as c:
        pid, sha = await src_module.resolve_project(
            "http://code/aigs/mg/sts.git", "main",
            access_token="tok", gitlab_url="http://code", client=c,
        )
    assert pid == 42 and sha == "abc123"


async def test_resolve_project_404_degrades() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"message": "404 Project Not Found"})

    async with _mock_client(handler) as c:
        assert await src_module.resolve_project(
            "http://code/x.git", "main",
            access_token="tok", gitlab_url="http://code", client=c,
        ) == (None, None)


async def test_resolve_project_head_failure_keeps_id() -> None:
    # project resolves but commit lookup fails → (id, None): a sha must be
    # supplied by the caller, but at least the project id is usable.
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/repository/commits"):
            return httpx.Response(500)
        return httpx.Response(200, json={"id": 7})

    async with _mock_client(handler) as c:
        pid, sha = await src_module.resolve_project(
            "http://code/x.git", "main",
            access_token="tok", gitlab_url="http://code", client=c,
        )
    assert pid == 7 and sha is None
