"""CodeQL-backed call graph provider — ADR-0015 §5.

Replaces `StubCallGraphProvider` (which returns the whole handler file)
with a real call-graph extractor backed by CodeQL.

Subprocess steps:

  1. DB build via shared `CodeQLDatabaseBuilder` (cached per code_root)
  2. Query:    `codeql database analyze <db> <query.ql> --format=csv --output=-`

DB is shared with `CodeQLEngine` (security suite) — both consumers use
the same builder + cache directory so we never build the DB twice for
the same source tree.

The custom query lives at `backend/data/codeql_queries/<lang>/call-graph.ql`.
Each output row maps to a `ReachableMethod` per handler.

Failure modes:
  - codeql binary missing → builder returns None, provider returns []
  - DB build / query timeout → return [], log warning
  - CSV malformed → return [], log error
"""
from __future__ import annotations

import asyncio
import csv
import io
import logging
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from app.core.config import settings
from app.db.models import ServiceInterfaceRow

from .._base import SubprocessRunner, default_runner
from ..codeql_database import CodeQLDatabaseBuilder, codeql_ram_args, default_builder
from .scope import ReachableMethod

logger = logging.getLogger(__name__)

# Per-language query subpaths under `data/codeql_queries/`.
_LANGUAGE_QUERY_SUBPATH: dict[str, str] = {
    "java":       "java/call-graph.ql",
    # Future:
    # "python":     "python/call-graph.ql",
    # "javascript": "js/call-graph.ql",
    # "typescript": "js/call-graph.ql",
    # "go":         "go/call-graph.ql",
    # "csharp":     "csharp/call-graph.ql",
}


@dataclass
class _CodeQLEdges:
    """Output of one CodeQL run: handler_fqn → list of reachable methods."""

    by_handler: dict[str, list[ReachableMethod]]


class CodeQLCallGraphProvider:
    """`CallGraphProvider` implementation backed by CodeQL.

    Constructor knobs:
      - language:           which language's call-graph to extract
      - builder:            shared CodeQLDatabaseBuilder (default: singleton)
      - queries_root:       where call-graph.ql files live
      - query_timeout_*:    runtime of the query subprocess
      - runner:             injected subprocess runner (tests pass stub)
    """

    def __init__(
        self,
        *,
        language: str = "java",
        builder: CodeQLDatabaseBuilder | None = None,
        queries_root: Path | str | None = None,
        query_timeout_seconds: int | None = None,
        runner: SubprocessRunner | None = None,
    ) -> None:
        self._language = language
        if language not in _LANGUAGE_QUERY_SUBPATH:
            raise ValueError(
                f"Unsupported CodeQL language: {language!r}. "
                f"Supported: {sorted(_LANGUAGE_QUERY_SUBPATH)}"
            )
        self._builder = builder or default_builder()
        self._queries_root = Path(queries_root or "data/codeql_queries")
        self._query_timeout = float(
            query_timeout_seconds or settings.CODEQL_QUERY_TIMEOUT_SECONDS
        )
        self._runner = runner or default_runner
        # Cache: (code_root, language) → parsed edges. Same DB is reused
        # for every interface in a service-scan (avoid 100× re-queries).
        self._edges_cache: dict[tuple[str, str], _CodeQLEdges | None] = {}

    async def reachable_from(
        self, *, code_root: Path, interface: ServiceInterfaceRow
    ) -> list[ReachableMethod]:
        if interface.handler is None:
            return []
        edges = await self._get_edges(code_root)
        if edges is None:
            return []
        # `Callable.getQualifiedName()` returns FQN like com.x.UserController.list
        # (no parens / params). `interface.handler` is stored as `<class>.<method>`
        # from our Spring extractor — same shape.
        return list(edges.by_handler.get(interface.handler, []))

    # ── internals ────────────────────────────────────────────────

    async def _get_edges(self, code_root: Path) -> _CodeQLEdges | None:
        cache_key = (str(code_root.resolve()), self._language)
        if cache_key in self._edges_cache:
            return self._edges_cache[cache_key]

        edges = await self._run(code_root)
        self._edges_cache[cache_key] = edges
        return edges

    async def _run(self, code_root: Path) -> _CodeQLEdges | None:
        db_path = await self._builder.ensure(code_root, self._language)
        if db_path is None:
            return None

        query_path = self._queries_root / _LANGUAGE_QUERY_SUBPATH[self._language]
        if not query_path.is_file():
            logger.error(
                "CodeQL: query file not found at %s — language %s not configured",
                query_path, self._language,
            )
            return None

        csv_text = await self._run_query(db_path, query_path)
        if csv_text is None:
            return None

        return _parse_edges_csv(csv_text)

    async def _run_query(self, db_path: Path, query_path: Path) -> str | None:
        argv = [
            self._builder._binary, "database", "analyze",
            str(db_path),
            str(query_path),
            "--format=csv",
            "--output=-",
            "--quiet",
            "--no-rerun",
            *codeql_ram_args(),
        ]
        logger.info("CodeQL: running query %s against %s", query_path.name, db_path)
        try:
            result = await self._runner(argv, self._query_timeout)
        except asyncio.TimeoutError:
            logger.warning(
                "CodeQL: query exceeded %ds — skipping", self._query_timeout
            )
            return None
        except FileNotFoundError:
            logger.warning("CodeQL binary not found at query time")
            return None
        if result.returncode != 0:
            stderr_text = result.stderr.decode("utf-8", errors="replace")
            logger.error(
                "CodeQL: query failed rc=%d stderr=%s",
                result.returncode, stderr_text[:500],
            )
            return None
        return result.stdout.decode("utf-8", errors="replace")


# ── CSV parsing ─────────────────────────────────────────────────────


def _parse_edges_csv(csv_text: str) -> _CodeQLEdges:
    """Parse CodeQL CSV output into handler→reachable edges.

    Expected columns (from call-graph.ql `select`):
      handler_fqn, reachable_fqn, file_path, start_line, end_line
    """
    by_handler: dict[str, list[ReachableMethod]] = defaultdict(list)
    seen: set[tuple[str, str, str, int, int]] = set()

    reader = csv.reader(io.StringIO(csv_text))
    for row in reader:
        if len(row) < 5:
            continue
        if row[0].strip().lower() == "handler_fqn":
            continue
        handler = row[0].strip().strip('"')
        reachable = row[1].strip().strip('"')
        file_path = row[2].strip().strip('"')
        try:
            start = int(row[3].strip())
            end = int(row[4].strip())
        except (ValueError, IndexError):
            continue
        if not handler or not reachable:
            continue
        key = (handler, reachable, file_path, start, end)
        if key in seen:
            continue
        seen.add(key)
        by_handler[handler].append(ReachableMethod(
            fqn=reachable, file_path=file_path,
            start_line=start, end_line=end,
        ))

    return _CodeQLEdges(by_handler=dict(by_handler))
