"""FastAPI (Python) interface extractor.

Walks a code root, finds every `*.py` file that imports FastAPI, and
extracts endpoint declarations:

  @app.get("/users")                 — direct on FastAPI() / APIRouter()
  @app.post("/users")
  @app.put / @app.delete / @app.patch
  @app.options / @app.head
  @app.api_route("/x", methods=["GET","POST"])

Router prefix handling:

  router = APIRouter(prefix="/v1")     ← we read this
  app.include_router(router, prefix="/api")   ← AND we read this

Both stack on top of any `@router.get("/users")` decorator. We track:

  router_prefixes_local      — what the file declared at construction
  app.include_router prefix  — what mounting added (best-effort)

Handler class: None (FastAPI handlers are typically free functions; APIs
on classes do exist via `@router.get` on @cbv classes but Phase 1 treats
them as flat).
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

from .._path_util import is_test_path, join_path, relative_path
from ..base import ExtractedInterface

logger = logging.getLogger(__name__)


# FastAPI methods that map to HTTP verbs. `api_route` is special-cased.
_HTTP_METHOD_DECORATORS = {
    "get": "GET",
    "post": "POST",
    "put": "PUT",
    "delete": "DELETE",
    "patch": "PATCH",
    "options": "OPTIONS",
    "head": "HEAD",
    "trace": "TRACE",
}

# Pre-compiled regexes.
_RE_IMPORT_FASTAPI = re.compile(
    r"^\s*(?:from\s+fastapi\b|import\s+fastapi\b)", re.MULTILINE
)

# `@<obj>.<method>("/path", ...)` — captures (obj, method, args)
_RE_ROUTE_DECORATOR = re.compile(
    r"@(\w+)\.(get|post|put|delete|patch|options|head|trace|api_route)\s*"
    r"\(([^)]*)\)",
    re.DOTALL,
)

# `<name> = APIRouter(prefix="/x")` — captures (name, args)
_RE_ROUTER_CONSTRUCTOR = re.compile(
    r"^\s*(\w+)\s*=\s*APIRouter\s*\(([^)]*)\)", re.MULTILINE | re.DOTALL,
)

# `app.include_router(<name>, prefix="/api")` — captures (name, args)
_RE_INCLUDE_ROUTER = re.compile(
    r"\.\s*include_router\s*\(\s*(\w+)\s*(?:,\s*([^)]*))?\)",
    re.DOTALL,
)

# Inside an arg list, find `prefix="..."`
_RE_PREFIX_KW = re.compile(r"""prefix\s*=\s*["']([^"']*)["']""")

# `def name(` or `async def name(` — function declaration after a decorator
_RE_FUNC_DECL = re.compile(r"^\s*(?:async\s+)?def\s+(\w+)\s*\(", re.MULTILINE)

# Inside `@app.api_route(...)`, look for `methods=[...]`
_RE_METHODS_KW = re.compile(
    r"""methods\s*=\s*\[([^\]]*)\]""", re.DOTALL,
)
_RE_METHOD_TOKEN = re.compile(r"""["']([A-Z]+)["']""")

# Triple-quoted docstring at start of a function body — captures the
# raw inner text (excluding surrounding quotes).
_RE_DOCSTRING = re.compile(
    r"""^[ \t]*(?:r|u|R|U)?(?:'{3}|"{3})(.*?)(?:'{3}|"{3})""",
    re.DOTALL,
)


class FastApiExtractor:
    """Extracts FastAPI-style endpoint declarations from a Python code root."""

    def extract(self, code_root: Path) -> list[ExtractedInterface]:
        results: list[ExtractedInterface] = []
        for py_file in code_root.rglob("*.py"):
            if is_test_path(py_file.relative_to(code_root)
                            if py_file.is_absolute() else py_file):
                continue
            try:
                results.extend(self._extract_file(py_file, code_root))
            except Exception as exc:
                logger.warning(
                    "fastapi extractor: failed %s: %s", py_file, exc,
                )
                continue
        return results

    # ── per-file ─────────────────────────────────────────────────────

    def _extract_file(
        self, file: Path, code_root: Path
    ) -> list[ExtractedInterface]:
        text = file.read_text(encoding="utf-8", errors="replace")

        # Framework guard: only process files that import FastAPI.
        if not _RE_IMPORT_FASTAPI.search(text):
            return []

        rel_path = relative_path(file, code_root)
        # Resolve per-router prefix: APIRouter(prefix="/v1") + app.include_router(...)
        prefix_map = self._build_prefix_map(text)

        results: list[ExtractedInterface] = []
        for m in _RE_ROUTE_DECORATOR.finditer(text):
            obj_name = m.group(1)
            method_name = m.group(2)
            args = m.group(3)

            path_arg = _extract_first_string_arg(args)
            if path_arg is None:
                continue

            # Determine HTTP methods (api_route can be multi-method)
            if method_name == "api_route":
                methods = _extract_methods_list(args)
                if not methods:
                    continue
            else:
                methods = [_HTTP_METHOD_DECORATORS[method_name]]

            prefix = prefix_map.get(obj_name, "")
            full_path = join_path(prefix, path_arg) or "/"

            # Find the function being decorated (skip subsequent decorators)
            handler_method, description = _find_handler_and_doc(text, m.end())
            if handler_method is None:
                continue

            line_number = text.count("\n", 0, m.start()) + 1

            for http_method in methods:
                results.append(ExtractedInterface(
                    http_method=http_method,
                    path=full_path,
                    handler_class=None,
                    handler_method=handler_method,
                    file_path=rel_path,
                    line_number=line_number,
                    description=description,
                ))
        return results

    # ── prefix bookkeeping ───────────────────────────────────────────

    @staticmethod
    def _build_prefix_map(text: str) -> dict[str, str]:
        """Build {router_name: prefix} from APIRouter(...) + include_router(...).

        If a router has a constructor prefix AND is later included with
        a mount prefix, both stack: include_prefix + ctor_prefix. This
        matches FastAPI's runtime behavior.
        """
        ctor_prefix: dict[str, str] = {}
        for cm in _RE_ROUTER_CONSTRUCTOR.finditer(text):
            name = cm.group(1)
            args = cm.group(2)
            p = _RE_PREFIX_KW.search(args)
            ctor_prefix[name] = p.group(1) if p else ""

        mount_prefix: dict[str, str] = {}
        for im in _RE_INCLUDE_ROUTER.finditer(text):
            name = im.group(1)
            args = im.group(2) or ""
            p = _RE_PREFIX_KW.search(args)
            if p:
                mount_prefix[name] = p.group(1)

        # Compose
        full: dict[str, str] = {}
        all_routers = set(ctor_prefix) | set(mount_prefix)
        for name in all_routers:
            mounted = mount_prefix.get(name, "")
            ctor = ctor_prefix.get(name, "")
            full[name] = join_path(mounted, ctor.lstrip("/") if ctor else "")
            # join_path can return "" or "/x"; strip leading-slash artifact
            if full[name] in ("/", ""):
                full[name] = ""
        return full


# ── shared helpers (also used by other extractors transitively) ──────


def _extract_first_string_arg(args: str) -> str | None:
    """Pull out the first string literal in an arg list (positional path)."""
    m = re.search(r"""["']([^"']*)["']""", args)
    return m.group(1) if m else None


def _extract_methods_list(args: str) -> list[str]:
    m = _RE_METHODS_KW.search(args)
    if not m:
        return []
    inner = m.group(1)
    return [t.group(1).upper() for t in _RE_METHOD_TOKEN.finditer(inner)]


def _find_handler_and_doc(
    text: str, after_pos: int,
) -> tuple[str | None, str | None]:
    """Find the `def name(...)` decorated by the route, and its docstring.

    Walks past intervening decorators (the route may be stacked on top
    of e.g. `@dependencies(...)`).
    """
    window = text[after_pos : after_pos + 4000]
    # Strip leading whitespace + any further decorators
    pos = 0
    while pos < len(window):
        # whitespace
        while pos < len(window) and window[pos] in " \t\r\n":
            pos += 1
        if pos >= len(window):
            return None, None
        # comment
        if window[pos] == "#":
            nl = window.find("\n", pos)
            pos = nl + 1 if nl != -1 else len(window)
            continue
        # decorator → skip the whole line
        if window[pos] == "@":
            nl = window.find("\n", pos)
            pos = nl + 1 if nl != -1 else len(window)
            continue
        break

    remaining = window[pos:]
    fm = _RE_FUNC_DECL.match(remaining)
    if not fm:
        return None, None
    name = fm.group(1)

    # Find body start: end of the signature line, advance past `:`
    sig_end = remaining.find(":", fm.end())
    if sig_end == -1:
        return name, None
    body_start = sig_end + 1
    # Skip blank lines + leading indent until a non-blank line
    body = remaining[body_start:body_start + 2000]
    body_stripped = body.lstrip(" \t\r\n")
    doc_match = _RE_DOCSTRING.match(body_stripped)
    if not doc_match:
        return name, None
    raw = doc_match.group(1).strip()
    # First paragraph only (matches Spring extractor convention).
    first_para = raw.split("\n\n", 1)[0].strip()
    return name, first_para or None
