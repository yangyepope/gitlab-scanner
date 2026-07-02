"""Tests for MemoryCallGraphProvider — codebase-memory-mcp subprocess wrapper.

All tests use stub subprocess runners — no real `codebase-memory-mcp`
invocation. The runner dispatches on argv: `index_repository` vs
`query_graph`. Each interface costs 1 index (cached) + 1 query; the query
uses OPTIONAL MATCH so one round-trip returns the handler body (cols 0-3)
plus each reachable method (cols 4-7, null when the handler has no callees).
"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime
from pathlib import Path

from app.db.models import ServiceInterfaceRow
from app.services.engines._base import RunnerResult
from app.services.engines.ai import MemoryCallGraphProvider
from app.services.engines.ai.memory_call_graph_provider import _split_handler

_SCOPE_COLS = ["mfqn", "mfile", "ms", "me", "rfqn", "rfile", "rs", "re"]


# ── helpers ──────────────────────────────────────────────────────────


def _index_ok(project: str = "home-demo") -> bytes:
    return json.dumps({"project": project, "status": "indexed"}).encode()


def _scope(self_t: tuple, *reach_ts: tuple) -> bytes:
    """Build an OPTIONAL-MATCH scope payload: handler `self_t` repeated per
    reachable in `reach_ts`; a single self-only row (null r) when none."""
    if reach_ts:
        rows = [list(self_t) + list(r) for r in reach_ts]
    else:
        rows = [list(self_t) + [None, None, None, None]]
    return json.dumps({"columns": _SCOPE_COLS, "rows": rows, "total": len(rows)}).encode()


def _runner(index_resp: bytes, *query_resps: bytes):
    """Stub runner: index_repository → `index_resp`; each query_graph call
    returns the next `query_resps` entry (one per interface). Records argv."""
    calls: list[list[str]] = []
    queries = list(query_resps)

    async def runner(argv: list[str], timeout: float, env: dict | None = None) -> RunnerResult:
        calls.append(argv)
        if "index_repository" in argv:
            return RunnerResult(stdout=index_resp, stderr=b"", returncode=0)
        if "query_graph" in argv:
            stdout = queries.pop(0) if queries else _scope(("x", "x.java", 1, 1))
            return RunnerResult(stdout=stdout, stderr=b"", returncode=0)
        return RunnerResult(stdout=b"", stderr=b"", returncode=0)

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


# ── handler parsing ──────────────────────────────────────────────────


def test_split_handler_full_fqn() -> None:
    assert _split_handler("com.x.UserController.list") == (
        "list", "com.x.UserController",
    )


def test_split_handler_rejects_no_dot() -> None:
    assert _split_handler("list") is None


def test_split_handler_rejects_unsafe_chars() -> None:
    # A quote would break the Cypher string literal — refuse it.
    assert _split_handler('com.x.E"vil.m') is None


# ── happy path ───────────────────────────────────────────────────────


async def test_returns_self_plus_reachable(tmp_path: Path) -> None:
    scope = _scope(
        ("com.x.UserController.list", "UserController.java", 20, 30),   # self
        ("com.x.UserService.findAll", "UserService.java", 5, 40),
        ("com.x.UserRepo.all", "UserRepo.java", 1, 8),
    )
    runner, calls = _runner(_index_ok(), scope)
    provider = MemoryCallGraphProvider(runner=runner)

    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface("com.x.UserController.list"),
    )

    fqns = sorted(r.fqn for r in reachable)
    assert fqns == [
        "com.x.UserController.list",
        "com.x.UserRepo.all",
        "com.x.UserService.findAll",
    ]
    # 1 index + 1 query (single round-trip via OPTIONAL MATCH).
    assert sum("index_repository" in c for c in calls) == 1
    assert sum("query_graph" in c for c in calls) == 1
    # The handler's own body is first.
    assert reachable[0].fqn == "com.x.UserController.list"


async def test_handler_with_no_callees_returns_just_self(tmp_path: Path) -> None:
    scope = _scope(("com.x.UserController.list", "UserController.java", 20, 30))
    runner, _ = _runner(_index_ok(), scope)
    provider = MemoryCallGraphProvider(runner=runner)
    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface("com.x.UserController.list"),
    )
    assert len(reachable) == 1
    assert reachable[0].fqn == "com.x.UserController.list"


async def test_dedup_self_and_reachable_overlap(tmp_path: Path) -> None:
    same = ("com.x.UserController.list", "UserController.java", 20, 30)
    runner, _ = _runner(_index_ok(), _scope(same, same, same))
    provider = MemoryCallGraphProvider(runner=runner)
    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface("com.x.UserController.list"),
    )
    assert len(reachable) == 1


async def test_query_payload_anchors_class_and_uses_optional_match(tmp_path: Path) -> None:
    runner, calls = _runner(_index_ok(), _scope(("a", "a.java", 1, 1)))
    provider = MemoryCallGraphProvider(runner=runner, max_depth=4)
    await provider.reachable_from(
        code_root=tmp_path, interface=_interface("com.x.UserController.list"),
    )
    cypher = next(
        json.loads(c[-1])["query"] for c in calls if "query_graph" in c
    )
    assert "OPTIONAL MATCH" in cypher
    assert "CALLS*1..4" in cypher
    assert 'm.name = "list"' in cypher
    # Trailing dot anchors the class to a segment boundary (fix for the
    # com.x.UserController vs com.x.UserControllerV2 over-match).
    assert 'CONTAINS "com.x.UserController."' in cypher


# ── caching ──────────────────────────────────────────────────────────


async def test_index_cached_across_interfaces(tmp_path: Path) -> None:
    runner, calls = _runner(
        _index_ok(),
        _scope(("a", "a.java", 1, 1)),
        _scope(("b", "b.java", 1, 1)),
    )
    provider = MemoryCallGraphProvider(runner=runner)

    await provider.reachable_from(code_root=tmp_path, interface=_interface("com.x.A.one"))
    await provider.reachable_from(code_root=tmp_path, interface=_interface("com.x.B.two"))
    # Index built once, reused for the second interface.
    assert sum("index_repository" in c for c in calls) == 1
    assert sum("query_graph" in c for c in calls) == 2


# ── cache management: HOME injection + LRU eviction ──────────────────


def _lru_runner():
    """Stub runner returning a distinct project per code_root (derived from
    the index payload's repo_path), so eviction targets are identifiable."""
    calls: list[list[str]] = []

    async def runner(argv: list[str], timeout: float, env: dict | None = None) -> RunnerResult:
        calls.append(argv)
        if "index_repository" in argv:
            repo = json.loads(argv[-1])["repo_path"]
            name = "proj-" + Path(repo).name
            return RunnerResult(json.dumps({"project": name}).encode(), b"", 0)
        if "query_graph" in argv:
            return RunnerResult(_scope(("x", "x.java", 1, 1)), b"", 0)
        if "delete_project" in argv:
            return RunnerResult(b"{}", b"", 0)
        return RunnerResult(b"", b"", 0)

    return runner, calls


async def test_injects_home_into_memory_subprocess(tmp_path: Path) -> None:
    # The tool keys its data dir off $HOME; the provider must inject
    # HOME=<cache_dir> into every memory subprocess (index + query).
    seen: list[dict | None] = []

    async def runner(argv, timeout, env=None):
        seen.append(env)
        if "index_repository" in argv:
            return RunnerResult(_index_ok(), b"", 0)
        return RunnerResult(_scope(("a", "a.java", 1, 1)), b"", 0)

    cache = tmp_path / "mem-cache"
    provider = MemoryCallGraphProvider(runner=runner, cache_dir=str(cache))
    await provider.reachable_from(code_root=tmp_path, interface=_interface())

    assert seen, "runner was never called"
    assert all(e is not None and e.get("HOME") == str(cache) for e in seen)


async def test_lru_evicts_oldest_project_over_cap(tmp_path: Path) -> None:
    runner, calls = _lru_runner()
    provider = MemoryCallGraphProvider(runner=runner, max_projects=2)

    for name in ("a", "b", "c"):
        await provider.reachable_from(
            code_root=tmp_path / name, interface=_interface(),
        )

    # 3rd index pushes the cache over cap=2 → oldest (proj-a) is deleted.
    deletes = [json.loads(c[-1])["project"] for c in calls if "delete_project" in c]
    assert deletes == ["proj-a"]

    # Its cache entry was dropped, so re-scanning code_root 'a' re-indexes.
    before = sum("index_repository" in c for c in calls)
    await provider.reachable_from(code_root=tmp_path / "a", interface=_interface())
    assert sum("index_repository" in c for c in calls) == before + 1


async def test_no_eviction_under_cap(tmp_path: Path) -> None:
    runner, calls = _lru_runner()
    provider = MemoryCallGraphProvider(runner=runner, max_projects=5)
    for name in ("a", "b"):
        await provider.reachable_from(
            code_root=tmp_path / name, interface=_interface(),
        )
    assert not any("delete_project" in c for c in calls)


# ── failure modes (all → []) ─────────────────────────────────────────


async def test_handler_none_returns_empty(tmp_path: Path) -> None:
    runner, calls = _runner(_index_ok(), _scope(("a", "a.java", 1, 1)))
    provider = MemoryCallGraphProvider(runner=runner)
    row = _interface()
    row.handler = None
    assert await provider.reachable_from(code_root=tmp_path, interface=row) == []
    # No subprocess at all — bailed before indexing.
    assert calls == []


async def test_unparseable_handler_returns_empty(tmp_path: Path) -> None:
    runner, calls = _runner(_index_ok(), _scope(("a", "a.java", 1, 1)))
    provider = MemoryCallGraphProvider(runner=runner)
    assert await provider.reachable_from(
        code_root=tmp_path, interface=_interface("noDotsHandler"),
    ) == []
    assert calls == []


async def test_binary_not_found_returns_empty(tmp_path: Path) -> None:
    async def boom(argv, timeout, env=None):
        raise FileNotFoundError("codebase-memory-mcp not in PATH")

    provider = MemoryCallGraphProvider(runner=boom)
    assert await provider.reachable_from(
        code_root=tmp_path, interface=_interface(),
    ) == []


async def test_index_failure_returns_empty_and_not_retried(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    async def runner(argv, timeout, env=None):
        calls.append(argv)
        if "index_repository" in argv:
            return RunnerResult(b"", b"index boom", 1)
        return RunnerResult(_scope(("a", "a.java", 1, 1)), b"", 0)

    provider = MemoryCallGraphProvider(runner=runner)
    assert await provider.reachable_from(
        code_root=tmp_path, interface=_interface("com.x.A.one"),
    ) == []
    # Second interface, same code_root: failed index is cached (None), so we
    # do NOT re-attempt the doomed index, and never reach the query.
    assert await provider.reachable_from(
        code_root=tmp_path, interface=_interface("com.x.B.two"),
    ) == []
    assert sum("index_repository" in c for c in calls) == 1
    assert sum("query_graph" in c for c in calls) == 0


async def test_index_no_project_returns_empty(tmp_path: Path) -> None:
    runner, _ = _runner(json.dumps({"status": "indexed"}).encode(), _scope(("a", "a.java", 1, 1)))
    provider = MemoryCallGraphProvider(runner=runner)
    assert await provider.reachable_from(
        code_root=tmp_path, interface=_interface(),
    ) == []


async def test_query_timeout_returns_empty(tmp_path: Path) -> None:
    async def runner(argv, timeout, env=None):
        if "index_repository" in argv:
            return RunnerResult(_index_ok(), b"", 0)
        raise asyncio.TimeoutError()

    provider = MemoryCallGraphProvider(runner=runner)
    assert await provider.reachable_from(
        code_root=tmp_path, interface=_interface(),
    ) == []


async def test_malformed_json_returns_empty(tmp_path: Path) -> None:
    runner, _ = _runner(_index_ok(), b"not json")
    provider = MemoryCallGraphProvider(runner=runner)
    assert await provider.reachable_from(
        code_root=tmp_path, interface=_interface(),
    ) == []


async def test_query_nonzero_returns_empty(tmp_path: Path) -> None:
    async def runner(argv, timeout, env=None):
        if "index_repository" in argv:
            return RunnerResult(_index_ok(), b"", 0)
        return RunnerResult(b"", b"cypher error", 1)

    provider = MemoryCallGraphProvider(runner=runner)
    assert await provider.reachable_from(
        code_root=tmp_path, interface=_interface(),
    ) == []


async def test_malformed_rows_dropped(tmp_path: Path) -> None:
    # Good self + one good reachable + bad reachable cols.
    payload = json.dumps({
        "columns": _SCOPE_COLS,
        "rows": [
            ["com.x.C.h", "C.java", 1, 9, "com.x.S.f", "S.java", 5, 40],   # good
            ["com.x.C.h", "C.java", 1, 9, "com.x.S.g", "S.java", "x", 40],  # bad int
            ["only", "three"],                                              # too few cols
            ["com.x.C.h", "C.java", 1, 9, "", "", 1, 5],                    # empty reachable
        ],
        "total": 4,
    }).encode()
    runner, _ = _runner(_index_ok(), payload)
    provider = MemoryCallGraphProvider(runner=runner)
    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface(),
    )
    assert sorted(r.fqn for r in reachable) == ["com.x.C.h", "com.x.S.f"]


async def test_stray_log_line_on_stdout_tolerated(tmp_path: Path) -> None:
    # A leaked log line before the JSON should not break parsing — the
    # parser scans from the end for a JSON object.
    polluted = b"level=info msg=query.run\n" + _scope(
        ("com.x.C.h", "C.java", 1, 9),
        ("com.x.S.f", "S.java", 5, 40),
    )
    runner, _ = _runner(_index_ok(), polluted)
    provider = MemoryCallGraphProvider(runner=runner)
    reachable = await provider.reachable_from(
        code_root=tmp_path, interface=_interface(),
    )
    assert any(r.fqn == "com.x.S.f" for r in reachable)
