"""Gin (Go) interface extractor.

Walks a code root, finds every `*.go` file that imports
`github.com/gin-gonic/gin`, and extracts endpoint declarations:

  r := gin.Default()
  r.GET("/users", handler)
  r.POST("/users", h1, h2, handler)             ← last positional is the handler
  r.Any("/x", handler)                          ← all-methods catch-all

Group prefix handling:

  v1 := r.Group("/v1")
  {
      v1.GET("/users", handler)                  → /v1/users
  }
  nested := v1.Group("/admin")                   ← stacks; prefix = /v1/admin

Handler class: None (Go endpoints are usually free functions or method
expressions). Handler method: identifier name of the last positional arg.

Description: leading line comments (`// …`) immediately above the call,
joined into one paragraph.
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

from .._path_util import is_test_path, join_path, relative_path
from ..base import ExtractedInterface
from ..javascript.express import (
    _last_handler_arg,
    _scan_balanced,
    _split_first_arg,
)

logger = logging.getLogger(__name__)


_HTTP_METHODS = {
    "GET":     "GET",
    "POST":    "POST",
    "PUT":     "PUT",
    "DELETE":  "DELETE",
    "PATCH":   "PATCH",
    "OPTIONS": "OPTIONS",
    "HEAD":    "HEAD",
    "Any":     "ANY",          # Gin's all-methods method
    "Handle":  "ANY",          # generic Handle(method, …) — fall through
}

_RE_IMPORT_GIN = re.compile(
    r"""(?:^\s*import\s+"github\.com/gin-gonic/gin"|"""
    r"""^\s*"github\.com/gin-gonic/gin"|"""
    r"""\bgin-gonic/gin\b)""",
    re.MULTILINE,
)

# r.GET("/path"  …  (then balanced-paren walk to find the close)
_RE_ROUTE_CALL_START = re.compile(
    r"""\b(\w+)\s*\.\s*(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD|Any)\s*\(""",
)

# x := r.Group("/v1")  or  x := g.Group("/sub")
_RE_GROUP_DECL = re.compile(
    r"""\b(\w+)\s*:?=\s*(\w+)\s*\.\s*Group\s*\(\s*("(?:[^"\\]|\\.)*"|`[^`]*`)\s*\)""",
    re.DOTALL,
)

_RE_TRAILING_IDENT = re.compile(r"""(?:^|,)\s*([\w\.]+)\s*$""")  # legacy


class GinExtractor:
    """Extracts Gin-style endpoint declarations from a Go code root."""

    def extract(self, code_root: Path) -> list[ExtractedInterface]:
        results: list[ExtractedInterface] = []
        for go_file in code_root.rglob("*.go"):
            if is_test_path(
                go_file.relative_to(code_root) if go_file.is_absolute()
                else go_file
            ):
                continue
            try:
                results.extend(self._extract_file(go_file, code_root))
            except Exception as exc:
                logger.warning("gin extractor: failed %s: %s", go_file, exc)
                continue
        return results

    # ── per-file ─────────────────────────────────────────────────────

    def _extract_file(
        self, file: Path, code_root: Path
    ) -> list[ExtractedInterface]:
        text = file.read_text(encoding="utf-8", errors="replace")
        if not _RE_IMPORT_GIN.search(text):
            return []

        rel_path = relative_path(file, code_root)
        prefix_map = self._build_prefix_map(text)

        results: list[ExtractedInterface] = []
        for m in _RE_ROUTE_CALL_START.finditer(text):
            obj = m.group(1)
            method = m.group(2)
            args_start = m.end()
            args_str = _scan_balanced(text, args_start)
            if args_str is None:
                continue

            path_quoted, tail = _split_first_arg(args_str)
            if path_quoted is None:
                continue
            path = _strip_quotes(path_quoted)
            if path is None:
                continue

            prefix = prefix_map.get(obj, "")
            full_path = join_path(prefix, path) or "/"

            handler_name = _last_handler_arg(tail) or "(anonymous)"
            line_number = text.count("\n", 0, m.start()) + 1
            description = _leading_line_comments(text, m.start())

            results.append(ExtractedInterface(
                http_method=_HTTP_METHODS[method],
                path=full_path,
                handler_class=None,
                handler_method=handler_name,
                file_path=rel_path,
                line_number=line_number,
                description=description,
            ))
        return results

    @staticmethod
    def _build_prefix_map(text: str) -> dict[str, str]:
        """Resolve nested .Group(...) calls into absolute prefixes.

        Two passes: collect (var, parent, path) tuples, then resolve
        each var's prefix transitively up the chain.
        """
        edges: dict[str, tuple[str, str]] = {}
        for m in _RE_GROUP_DECL.finditer(text):
            var = m.group(1)
            parent = m.group(2)
            path = _strip_quotes(m.group(3)) or ""
            edges[var] = (parent, path)

        resolved: dict[str, str] = {}

        def resolve(var: str, seen: set[str]) -> str:
            if var in resolved:
                return resolved[var]
            if var in seen:
                # Cycle (shouldn't happen) — bail out as empty prefix.
                return ""
            seen.add(var)
            edge = edges.get(var)
            if edge is None:
                return ""
            parent, path = edge
            parent_prefix = resolve(parent, seen)
            combined = join_path(parent_prefix, path) or ""
            resolved[var] = combined if combined != "/" else ""
            return resolved[var]

        for var in edges:
            resolve(var, set())
        return resolved


# ── helpers ──────────────────────────────────────────────────────────


def _strip_quotes(quoted: str) -> str | None:
    if not quoted:
        return None
    if (quoted.startswith('"') and quoted.endswith('"')) or \
       (quoted.startswith("`") and quoted.endswith("`")):
        return quoted[1:-1]
    return None


def _leading_line_comments(text: str, before: int) -> str | None:
    """Walk backwards over `//` lines immediately above `before`.

    Stops at the first non-comment, non-blank line. Joins multi-line
    comments into one paragraph (mirrors Spring's Javadoc-first-para
    convention).
    """
    # Find the start of the line at `before`
    line_start = text.rfind("\n", 0, before) + 1
    # Walk upwards, collecting consecutive // lines (skipping blank
    # leading whitespace on each).
    collected: list[str] = []
    pos = line_start - 1
    while pos > 0:
        prev_nl = text.rfind("\n", 0, pos)
        prev_line = text[prev_nl + 1:pos]
        stripped = prev_line.strip()
        if stripped.startswith("//"):
            collected.append(stripped.lstrip("/").strip())
            pos = prev_nl
        elif stripped == "":
            # Allow a single blank line between code and comment? Be
            # strict — blanks break the association.
            break
        else:
            break
    if not collected:
        return None
    collected.reverse()
    return " ".join(filter(None, collected)) or None
