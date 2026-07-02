"""Tests for CodeQLCallGraphProvider — DB build + query subprocess wrapper.

All tests use stub subprocess runners — no real codeql invocation. The
.ql query file's correctness is validated when run against real CodeQL
(out of scope for this test module).
"""
from __future__ import annotations

import asyncio
import hashlib
from datetime import datetime
from pathlib import Path

import pytest

from app.db.models import ServiceInterfaceRow
from app.services.engines._base import RunnerResult
from app.services.engines.ai import CodeQLCallGraphProvider
from app.services.engines.codeql_database import CodeQLDatabaseBuilder


# ── helpers ──────────────────────────────────────────────────────────


def _make_runner(stdout: bytes = b"", stderr: bytes = b"", returncode: int = 0):
    """Build a stub runner that records argv called with."""
    calls: list[list[str]] = []

    async def runner(argv: list[str], timeout: float, env: dict | None = None) -> RunnerResult:
        calls.append(argv)
        return RunnerResult(stdout=stdout, stderr=stderr, returncode=returncode)

    return runner, calls


def _multi_runner(*responses: tuple[bytes, bytes, int]):
    """Stub that returns a different result per call (DB build, then query)."""
    calls: list[list[str]] = []
    rs = list(responses)

    async def runner(argv: list[str], timeout: float, env: dict | None = None) -> RunnerResult:
        calls.append(argv)
        if rs:
            stdout, stderr, rc = rs.pop(0)
        else:
            stdout, stderr, rc = b"", b"", 0
        return RunnerResult(stdout=stdout, stderr=stderr, returncode=rc)

    return runner, calls


def _interface(handler: str = "com.x.UserController.list") -> ServiceInterfaceRow:
    row = ServiceInterfaceRow(
        service_name="demo",
        http_method="GET",
        path="/api/users",
        handler=handler,
        file_path="src/UserController.java",
        line_number=20,
        source="code",
        extracted_at=datetime.now(),
    )
    row.id = 1
    return row


_DEFAULT_QUERIES_ROOT = Path(__file__).resolve().parents[5] / "backend" / "data" / "codeql_queries"
# Many test environments may have different paths — point at the real
# query file location relative to the repo root via the existing
# project structure. Fallback to one we'll create on-the-fly.


def _make_query_root(tmp_path: Path) -> Path:
    """Create a directory containing the java/call-graph.ql sentinel
    file (content doesn't matter — we never actually run CodeQL)."""
    q_root = tmp_path / "queries"
    q_dir = q_root / "java"
    q_dir.mkdir(parents=True)
    (q_dir / "call-graph.ql").write_text("// stub query for tests")
    return q_root


# ── reachable_from happy path ────────────────────────────────────────


async def test_returns_reachable_methods_for_handler(tmp_path: Path) -> None:
    csv = (
        b"handler_fqn,reachable_fqn,file_path,start_line,end_line\n"
        b"com.x.UserController.list,com.x.UserController.list,UserController.java,20,30\n"
        b"com.x.UserController.list,com.x.UserService.findAll,UserService.java,5,40\n"
    )
    runner, calls = _multi_runner(
        (b"", b"", 0),     # DB build → success
        (csv, b"", 0),     # query → CSV
    )
    provider = CodeQLCallGraphProvider(
        builder=CodeQLDatabaseBuilder(cache_dir=tmp_path / "db-cache", runner=runner),
        queries_root=_make_query_root(tmp_path),
        runner=runner,
    )

    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface("com.x.UserController.list"),
    )

    assert len(reachable) == 2
    fqns = sorted(r.fqn for r in reachable)
    assert fqns == ["com.x.UserController.list", "com.x.UserService.findAll"]
    files = sorted(r.file_path for r in reachable)
    assert files == ["UserController.java", "UserService.java"]


async def test_unknown_handler_returns_empty(tmp_path: Path) -> None:
    csv = (
        b"handler_fqn,reachable_fqn,file_path,start_line,end_line\n"
        b"com.x.OtherController.x,com.x.OtherController.x,Other.java,1,5\n"
    )
    runner, _ = _multi_runner((b"", b"", 0), (csv, b"", 0))
    provider = CodeQLCallGraphProvider(
        builder=CodeQLDatabaseBuilder(cache_dir=tmp_path / "db-cache", runner=runner),
        queries_root=_make_query_root(tmp_path),
        runner=runner,
    )

    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface("com.x.UserController.list"),
    )
    assert reachable == []   # query worked but no row matched this handler


async def test_handler_none_returns_empty(tmp_path: Path) -> None:
    runner, _ = _make_runner()
    provider = CodeQLCallGraphProvider(
        builder=CodeQLDatabaseBuilder(cache_dir=tmp_path / "db-cache", runner=runner),
        queries_root=_make_query_root(tmp_path),
        runner=runner,
    )
    row = _interface()
    row.handler = None
    assert await provider.reachable_from(code_root=tmp_path, interface=row) == []


# ── caching ─────────────────────────────────────────────────────────


async def test_db_cache_reused_across_calls(tmp_path: Path) -> None:
    """Second call against same (code_root, language) should not re-run
    subprocess — the parsed edges are cached in-memory."""
    csv = (
        b"handler_fqn,reachable_fqn,file_path,start_line,end_line\n"
        b"com.x.UserController.list,com.x.UserService.findAll,UserService.java,5,40\n"
    )
    runner, calls = _multi_runner(
        (b"", b"", 0),     # DB build
        (csv, b"", 0),     # query
    )
    provider = CodeQLCallGraphProvider(
        builder=CodeQLDatabaseBuilder(cache_dir=tmp_path / "db-cache", runner=runner),
        queries_root=_make_query_root(tmp_path),
        runner=runner,
    )

    await provider.reachable_from(
        code_root=tmp_path, interface=_interface("com.x.UserController.list"),
    )
    # Second interface in the same code_root — should hit cache
    await provider.reachable_from(
        code_root=tmp_path, interface=_interface("com.x.UserController.create"),
    )
    # Only 2 subprocess calls total (build + query); not 4
    assert len(calls) == 2


async def test_db_path_differs_per_code_root(tmp_path: Path) -> None:
    """Two different code_roots produce different DB paths so caches don't collide."""
    runner, _ = _make_runner()
    builder = CodeQLDatabaseBuilder(cache_dir=tmp_path / "db-cache", runner=runner)
    p1 = builder._db_path_for(tmp_path / "service-a", "java")
    p2 = builder._db_path_for(tmp_path / "service-b", "java")
    assert p1 != p2
    assert p1.parent == p2.parent   # same cache root


async def test_existing_db_skips_build(tmp_path: Path) -> None:
    """If db dir already exists on disk, skip `codeql database create`."""
    cache_dir = tmp_path / "db-cache"
    cache_dir.mkdir()
    # Pre-create the DB directory at the path the builder will compute
    csv = (
        b"handler_fqn,reachable_fqn,file_path,start_line,end_line\n"
        b"com.x.UserController.list,com.x.UserController.list,U.java,1,5\n"
    )
    runner, calls = _multi_runner((csv, b"", 0))   # ONLY query, no build

    builder = CodeQLDatabaseBuilder(cache_dir=cache_dir, runner=runner)
    provider = CodeQLCallGraphProvider(
        builder=builder, queries_root=_make_query_root(tmp_path),
        runner=runner,
    )
    # Manually create the expected DB path AS A FINALIZED DB — the
    # `db-<lang>/` subdir with content is what _is_finalized() checks
    # for (incomplete DBs left by a crashed `database create` have only
    # `codeql-database.yml` and no extracted code under `db-<lang>/`).
    db_path = builder._db_path_for(tmp_path, "java")
    db_path.mkdir(parents=True)
    (db_path / "codeql-database.yml").write_text("# fake finalized db\n")
    fake_db_lang = db_path / "db-java"
    fake_db_lang.mkdir()
    (fake_db_lang / "marker.dat").write_bytes(b"fake content")

    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface(),
    )
    assert len(reachable) == 1
    # Only 1 subprocess call: query (no build)
    assert len(calls) == 1
    assert "analyze" in calls[0]


# ── failure modes ──────────────────────────────────────────────────


async def test_binary_not_found_returns_empty(tmp_path: Path) -> None:
    async def boom_runner(*args, **kwargs):
        raise FileNotFoundError("codeql not in PATH")

    provider = CodeQLCallGraphProvider(
        builder=CodeQLDatabaseBuilder(cache_dir=tmp_path / "db-cache", runner=boom_runner),
        queries_root=_make_query_root(tmp_path),
        runner=boom_runner,
    )
    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface(),
    )
    assert reachable == []   # graceful — engine optional


async def test_db_build_failure_returns_empty(tmp_path: Path) -> None:
    """Build returns non-zero AND finalize recovery also fails → no query."""
    runner, calls = _multi_runner(
        (b"", b"build failed", 1),       # DB build fails
        (b"", b"finalize failed", 1),    # manual finalize recovery also fails
    )
    provider = CodeQLCallGraphProvider(
        builder=CodeQLDatabaseBuilder(cache_dir=tmp_path / "db-cache", runner=runner),
        queries_root=_make_query_root(tmp_path),
        runner=runner,
    )
    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface(),
    )
    assert reachable == []
    # Build attempted, finalize attempted, no query call
    assert len(calls) == 2
    assert "create" in calls[0]
    assert "finalize" in calls[1]


async def test_query_failure_returns_empty(tmp_path: Path) -> None:
    runner, _ = _multi_runner(
        (b"", b"", 0),                  # DB build OK
        (b"", b"query syntax error", 1),  # query fails
    )
    provider = CodeQLCallGraphProvider(
        builder=CodeQLDatabaseBuilder(cache_dir=tmp_path / "db-cache", runner=runner),
        queries_root=_make_query_root(tmp_path),
        runner=runner,
    )
    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface(),
    )
    assert reachable == []


async def test_query_timeout_returns_empty(tmp_path: Path) -> None:
    async def slow_runner(argv: list[str], timeout: float, env: dict | None = None) -> RunnerResult:
        if "create" in argv:
            return RunnerResult(b"", b"", 0)   # build OK
        raise asyncio.TimeoutError()           # query times out

    provider = CodeQLCallGraphProvider(
        builder=CodeQLDatabaseBuilder(cache_dir=tmp_path / "db-cache", runner=slow_runner),
        queries_root=_make_query_root(tmp_path),
        runner=slow_runner,
    )
    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface(),
    )
    assert reachable == []


async def test_query_file_missing_returns_empty(tmp_path: Path) -> None:
    """If language config has no query file at the expected path → fail safe."""
    # Cache dir exists, but queries_root doesn't have the .ql file
    runner, _ = _multi_runner((b"", b"", 0))
    provider = CodeQLCallGraphProvider(
        builder=CodeQLDatabaseBuilder(cache_dir=tmp_path / "db-cache", runner=runner),
        queries_root=tmp_path / "missing-queries",   # doesn't exist
        runner=runner,
    )
    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface(),
    )
    assert reachable == []


# ── language config ────────────────────────────────────────────────


def test_unsupported_language_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Unsupported CodeQL language"):
        CodeQLCallGraphProvider(language="rust")


# ── CSV parsing edge cases ─────────────────────────────────────────


async def test_malformed_csv_rows_dropped(tmp_path: Path) -> None:
    """Bad rows (missing columns, non-int lines) shouldn't crash — skip them."""
    csv = (
        b"handler_fqn,reachable_fqn,file_path,start_line,end_line\n"
        b"com.x.UserController.list,com.x.UserService.findAll,UserService.java,5,40\n"
        b"missing_columns\n"                       # too few cols
        b"a,b,c,not_a_number,40\n"                  # bad int
        b",,,1,5\n"                                  # empty FQNs
    )
    runner, _ = _multi_runner((b"", b"", 0), (csv, b"", 0))
    provider = CodeQLCallGraphProvider(
        builder=CodeQLDatabaseBuilder(cache_dir=tmp_path / "db-cache", runner=runner),
        queries_root=_make_query_root(tmp_path),
        runner=runner,
    )
    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface("com.x.UserController.list"),
    )
    # Only the one good row survives
    assert len(reachable) == 1
    assert reachable[0].fqn == "com.x.UserService.findAll"


async def test_csv_dedup_within_same_handler(tmp_path: Path) -> None:
    csv = (
        b"handler_fqn,reachable_fqn,file_path,start_line,end_line\n"
        b"com.x.X.list,com.x.S.f,S.java,5,40\n"
        b"com.x.X.list,com.x.S.f,S.java,5,40\n"     # duplicate row
        b"com.x.X.list,com.x.S.f,S.java,5,40\n"     # duplicate again
    )
    runner, _ = _multi_runner((b"", b"", 0), (csv, b"", 0))
    provider = CodeQLCallGraphProvider(
        builder=CodeQLDatabaseBuilder(cache_dir=tmp_path / "db-cache", runner=runner),
        queries_root=_make_query_root(tmp_path),
        runner=runner,
    )
    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface("com.x.X.list"),
    )
    assert len(reachable) == 1
