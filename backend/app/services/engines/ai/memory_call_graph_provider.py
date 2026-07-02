"""codebase-memory-backed call graph provider — DISC decision (option C).

A `CallGraphProvider` implementation that resolves "methods reachable from
an interface's handler" using a local code knowledge graph built by the
`codebase-memory-mcp` binary (tree-sitter + type-aware LSP call resolution,
100% local, no LLM).

Why this exists / what it is NOT
--------------------------------
This provider feeds the AI engine a precise *call graph* (handler → service
→ repo → util), replacing the whole-file `StubCallGraphProvider` and, for
Java, sitting in front of `CodeQLCallGraphProvider` (faster, no DB build,
multi-language). It does **structural** analysis only — it does NOT do taint
/ data-flow analysis, so it does not replace CodeQL's security suite for
finding injection-class bugs. See docs/changelog/DISC for the full rationale.

Subprocess steps (both go through the injected `SubprocessRunner`):

  1. index:  `codebase-memory-mcp cli index_repository {"repo_path": <root>, "mode": "fast"}`
             run once per code_root (cached); returns the graph project name.
  2. query:  `codebase-memory-mcp cli query_graph {"project": <p>, "query": <cypher>}`
             ONE per interface — match the handler method, then (OPTIONAL
             MATCH) traverse CALLS to a bounded depth, returning the handler
             body + reachable methods + line ranges in a single round-trip.

Handler matching
----------------
`interface.handler` is a Java FQN like `com.x.UserController.list`. The graph
stores each method's `qualified_name` as a path-prefixed value that *contains*
the package+class FQN (e.g. `...src.main.java.com.x.UserController.UserController.list`).
We match by `name = <method>` AND `qualified_name CONTAINS "<class FQN>."` — the
trailing dot anchors the class to a segment boundary so `com.x.UserController`
does NOT also match a sibling `com.x.UserControllerV2`.

Failure modes (all degrade to `[]`, never raise through):
  - binary missing            → FileNotFoundError → []
  - index build fails/timeout → [] (cached so we don't retry every interface)
  - query fails/timeout       → []
  - JSON malformed / no match → []

Returning `[]` lets `FallbackCallGraphProvider` fall through to CodeQL → Stub.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
from pathlib import Path

from app.core.config import settings
from app.db.models import ServiceInterfaceRow

from .._base import SubprocessRunner, default_runner
from .scope import ReachableMethod

logger = logging.getLogger(__name__)

# Java/Kotlin FQNs and identifiers only contain these chars. We refuse to
# build a Cypher string from anything else (defense against breaking the
# quoted literal — identifiers can never legitimately contain `"`).
_SAFE_FQN = re.compile(r"^[\w.$]+$")


class MemoryCallGraphProvider:
    """`CallGraphProvider` backed by the codebase-memory knowledge graph.

    Constructor knobs:
      - binary:          path to the codebase-memory-mcp executable
      - index_timeout:   seconds for the one-off `index_repository` build
      - query_timeout:   seconds for each `query_graph` call
      - max_depth:       CALLS traversal depth (handler → ... → leaf)
      - max_reachable:   LIMIT on returned reachable methods (query safety cap)
      - cache_dir:       where the tool writes graph .db files (injected as
                         HOME into the memory subprocess only)
      - max_projects:    LRU bound on graphs kept on disk (oldest evicted)
      - runner:          injected subprocess runner (tests pass a stub)
    """

    def __init__(
        self,
        *,
        binary: str | None = None,
        index_timeout_seconds: float | None = None,
        query_timeout_seconds: float | None = None,
        max_depth: int | None = None,
        max_reachable: int | None = None,
        cache_dir: str | None = None,
        max_projects: int | None = None,
        runner: SubprocessRunner | None = None,
    ) -> None:
        self._binary = binary or settings.MEMORY_GRAPH_BINARY
        self._index_timeout = float(
            index_timeout_seconds or settings.MEMORY_GRAPH_INDEX_TIMEOUT_SECONDS
        )
        self._query_timeout = float(
            query_timeout_seconds or settings.MEMORY_GRAPH_QUERY_TIMEOUT_SECONDS
        )
        self._max_depth = int(max_depth or settings.MEMORY_GRAPH_MAX_DEPTH)
        self._max_reachable = int(
            max_reachable or settings.MEMORY_GRAPH_MAX_REACHABLE
        )
        self._cache_dir = Path(cache_dir or settings.MEMORY_GRAPH_CACHE_DIR)
        self._max_projects = int(
            max_projects or settings.MEMORY_GRAPH_CACHE_MAX_PROJECTS
        )
        # The binary keys its data dir off $HOME. Inject HOME into ONLY the
        # memory subprocess so graphs land in <cache_dir>/.cache/... on the
        # managed volume — the scanner's real HOME (.m2, claude CLI) is
        # untouched.
        self._home_env = {**os.environ, "HOME": str(self._cache_dir)}
        self._runner = runner or default_runner
        # Only manage the on-disk cache (mkdir + startup wipe) on the real
        # subprocess path. With an injected runner (tests) we never touch the
        # filesystem; LRU eviction still runs — it goes through the runner.
        self._manage_cache = runner is None
        self._prepared = False
        # code_root → project name. Value is None when indexing failed, so
        # we don't re-attempt a doomed index for every interface in a scan.
        self._project_cache: dict[str, str | None] = {}

    async def reachable_from(
        self, *, code_root: Path, interface: ServiceInterfaceRow
    ) -> list[ReachableMethod]:
        if not interface.handler:
            return []
        parsed = _split_handler(interface.handler)
        if parsed is None:
            return []
        method, class_fqn = parsed

        project = await self._ensure_indexed(code_root)
        if project is None:
            return []

        # One round-trip: the handler's own body + everything transitively
        # reachable from it (OPTIONAL MATCH so a handler with no callees
        # still returns its own body).
        return await self._query_scope(project, method, class_fqn)

    # ── internals ────────────────────────────────────────────────────

    async def _ensure_indexed(self, code_root: Path) -> str | None:
        key = str(code_root.resolve())
        if key in self._project_cache:
            return self._project_cache[key]

        self._prepare_cache_dir()
        payload = {"repo_path": str(code_root), "mode": "fast"}
        argv = [self._binary, "cli", "index_repository", json.dumps(payload)]
        logger.info("memory call graph: indexing %s", code_root)
        data = await self._run_json(argv, self._index_timeout, what="index")
        project = data.get("project") if isinstance(data, dict) else None
        if not project:
            logger.warning(
                "memory call graph: index produced no project for %s — "
                "provider yields [] (Fallback will use CodeQL/Stub)",
                code_root,
            )
        self._project_cache[key] = project
        if project:
            await self._evict_if_over_cap(key)
        return project

    async def _query_scope(
        self, project: str, method: str, class_fqn: str
    ) -> list[ReachableMethod]:
        # Trailing dot on class_fqn anchors the class to a path segment so
        # `com.x.UserController` does not also match `com.x.UserControllerV2`.
        cypher = (
            f'MATCH (m:Method) WHERE m.name = "{method}" '
            f'AND m.qualified_name CONTAINS "{class_fqn}." '
            f"OPTIONAL MATCH (m)-[:CALLS*1..{self._max_depth}]->(r:Method) "
            f"RETURN m.qualified_name AS mfqn, m.file_path AS mfile, "
            f"m.start_line AS ms, m.end_line AS me, "
            f"r.qualified_name AS rfqn, r.file_path AS rfile, "
            f"r.start_line AS rs, r.end_line AS re "
            f"LIMIT {self._max_reachable}"
        )
        payload = {"project": project, "query": cypher}
        argv = [self._binary, "cli", "query_graph", json.dumps(payload)]
        data = await self._run_json(argv, self._query_timeout, what="query")
        if not isinstance(data, dict):
            return []
        return _parse_scope_rows(data)

    async def _run_json(
        self, argv: list[str], timeout: float, *, what: str
    ) -> dict | None:
        try:
            result = await self._runner(argv, timeout, env=self._home_env)
        except asyncio.TimeoutError:
            logger.warning("memory call graph: %s exceeded %ds", what, timeout)
            return None
        except FileNotFoundError:
            logger.warning(
                "memory call graph: binary %r not found — provider disabled",
                self._binary,
            )
            return None
        if result.returncode != 0:
            stderr_text = result.stderr.decode("utf-8", errors="replace")
            logger.warning(
                "memory call graph: %s rc=%d stderr=%s",
                what, result.returncode, stderr_text[:300],
            )
            return None
        return _parse_json_stdout(result.stdout)

    # ── cache management ─────────────────────────────────────────────

    def _prepare_cache_dir(self) -> None:
        """Ensure the graph data dir exists and start each container run clean.

        Graphs are throwaway derived scope-data — persisting them across
        restarts has no value (a new run scans new SHAs), so we wipe the
        tool's data subdir once, on first use. Best-effort: a failure here
        must not break scanning (a broken dir just makes the index subprocess
        fail → [] → CodeQL/Stub fallback). Skipped entirely when a runner is
        injected (tests never touch the real filesystem).
        """
        if not self._manage_cache or self._prepared:
            return
        self._prepared = True
        # The binary writes to $HOME/.cache/codebase-memory-mcp/.
        data_dir = self._cache_dir / ".cache" / "codebase-memory-mcp"
        try:
            shutil.rmtree(data_dir, ignore_errors=True)
            self._cache_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            logger.warning(
                "memory call graph: could not prepare cache dir %s: %s",
                self._cache_dir, exc,
            )

    async def _evict_if_over_cap(self, current_key: str) -> None:
        """Keep at most MAX_PROJECTS graphs on disk (LRU by index order).

        RealScanner is a process singleton, so without this the project
        cache — and its `.db` files — grow for the container's whole
        lifetime. After each new index, delete_project the oldest surplus
        graph(s). Only successfully-built graphs (non-None) count and get
        deleted; the graph we just built is never the eviction target.
        Best-effort — a failed delete just leaves one extra `.db` on disk.
        """
        live = [k for k, v in self._project_cache.items() if v is not None]
        while len(live) > self._max_projects:
            oldest = live.pop(0)
            if oldest == current_key:
                continue  # never evict the graph we are about to query
            project = self._project_cache.pop(oldest, None)
            if not project:
                continue
            logger.info(
                "memory call graph: cache over cap (max %d), evicting %s",
                self._max_projects, project,
            )
            await self._delete_project(project)

    async def _delete_project(self, project: str) -> None:
        argv = [
            self._binary, "cli", "delete_project",
            json.dumps({"project": project}),
        ]
        # _run_json already swallows timeout / not-found / non-zero into a
        # warning + None, so a failed GC never propagates into the scan.
        await self._run_json(argv, self._query_timeout, what="delete")


# ── parsing helpers ──────────────────────────────────────────────────


def _split_handler(handler: str) -> tuple[str, str] | None:
    """`com.x.UserController.list` → (method='list', class_fqn='com.x.UserController').

    Returns None if the handler has no dotted class part or contains chars
    we won't embed in a Cypher literal.
    """
    handler = handler.strip()
    if "." not in handler or not _SAFE_FQN.match(handler):
        return None
    idx = handler.rfind(".")
    method = handler[idx + 1:]
    class_fqn = handler[:idx]
    if not method or not class_fqn:
        return None
    return method, class_fqn


def _parse_json_stdout(stdout: bytes) -> dict | None:
    """Parse the CLI's JSON result from stdout.

    The binary logs to stderr and prints the JSON result to stdout, but be
    defensive: if a stray log line leaks onto stdout, scan lines from the
    end for the last one that parses as a JSON object.
    """
    text = stdout.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass
    for line in reversed(text.splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            return obj
    return None


def _parse_scope_rows(data: dict) -> list[ReachableMethod]:
    """Map an OPTIONAL-MATCH `{columns, rows}` payload to ReachableMethods.

    Each row carries the handler method (cols 0-3: mfqn, mfile, ms, me) and
    one reachable method (cols 4-7: rfqn, rfile, rs, re — null when the
    handler has no callees). The handler body is emitted first; everything
    is deduped by (fqn, file, start, end).
    """
    rows = data.get("rows")
    if not isinstance(rows, list):
        return []

    seen: set[tuple[str, str, int, int]] = set()
    out: list[ReachableMethod] = []

    def add(fqn, file_path, s, e) -> None:
        if not fqn or not file_path:
            return
        try:
            start = int(s)
            end = int(e)
        except (TypeError, ValueError):
            return
        key = (str(fqn), str(file_path), start, end)
        if key in seen:
            return
        seen.add(key)
        out.append(ReachableMethod(
            fqn=str(fqn), file_path=str(file_path),
            start_line=start, end_line=end,
        ))

    for row in rows:
        if not isinstance(row, (list, tuple)) or len(row) < 8:
            continue
        add(row[0], row[1], row[2], row[3])   # handler body (self)
        add(row[4], row[5], row[6], row[7])   # reachable (null → skipped)
    return out
