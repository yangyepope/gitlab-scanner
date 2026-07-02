"""Flask (Python) interface extractor.

Walks a code root, finds every `*.py` file that imports Flask, and
extracts endpoint declarations:

  @app.route("/users", methods=["GET", "POST"])
  @app.get("/users")        — Flask 2.0+ shorthand
  @app.post("/users")
  @bp.route("/users")       — Blueprint
  app.add_url_rule("/x", view_func=foo, methods=["GET"])

Blueprint prefix handling:

  bp = Blueprint("users", __name__, url_prefix="/v1")
  app.register_blueprint(bp, url_prefix="/api")     ← stacks on top

We track:
  ctor url_prefix          — what the file declared at Blueprint construction
  register_blueprint kw    — what mounting added

Handler class is None (Flask handlers are typically free functions).
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

from .._path_util import is_test_path, join_path, relative_path
from ..base import ExtractedInterface
from .fastapi import (
    _RE_DOCSTRING,
    _RE_FUNC_DECL,
    _extract_first_string_arg,
)

logger = logging.getLogger(__name__)


# Flask 2.0+ shorthand decorators.
_HTTP_SHORTCUT_DECORATORS = {
    "get": "GET",
    "post": "POST",
    "put": "PUT",
    "delete": "DELETE",
    "patch": "PATCH",
    "options": "OPTIONS",
    "head": "HEAD",
}

# `from flask import …` / `import flask`
_RE_IMPORT_FLASK = re.compile(
    r"^\s*(?:from\s+flask\b|import\s+flask\b)", re.MULTILINE
)

# `@<obj>.route("/path", methods=[...])`
_RE_ROUTE_DECORATOR = re.compile(
    r"@(\w+)\.route\s*\(([^)]*)\)", re.DOTALL,
)

# `@<obj>.get("/path")` etc. (Flask 2.0+)
_RE_SHORTCUT_DECORATOR = re.compile(
    r"@(\w+)\.(get|post|put|delete|patch|options|head)\s*\(([^)]*)\)",
    re.DOTALL,
)

# `<name> = Blueprint("name", __name__, url_prefix="/v1")`
_RE_BLUEPRINT_CONSTRUCTOR = re.compile(
    r"^\s*(\w+)\s*=\s*Blueprint\s*\(([^)]*)\)", re.MULTILINE | re.DOTALL,
)

# `app.register_blueprint(bp, url_prefix="/api")`
_RE_REGISTER_BLUEPRINT = re.compile(
    r"\.\s*register_blueprint\s*\(\s*(\w+)\s*(?:,\s*([^)]*))?\)",
    re.DOTALL,
)

_RE_URL_PREFIX_KW = re.compile(r"""url_prefix\s*=\s*["']([^"']*)["']""")

# `app.add_url_rule("/x", "name", foo, methods=["GET"])` — non-decorator form.
_RE_ADD_URL_RULE = re.compile(
    r"\.\s*add_url_rule\s*\(([^)]*)\)", re.DOTALL,
)

_RE_METHODS_KW = re.compile(
    r"""methods\s*=\s*\[([^\]]*)\]""", re.DOTALL,
)
_RE_METHOD_TOKEN = re.compile(r"""["']([A-Z]+)["']""")

# view_func keyword OR positional view_func
_RE_VIEW_FUNC_KW = re.compile(r"""view_func\s*=\s*(\w+)""")


class FlaskExtractor:
    """Extracts Flask-style endpoint declarations from a Python code root."""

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
                    "flask extractor: failed %s: %s", py_file, exc,
                )
                continue
        return results

    # ── per-file ─────────────────────────────────────────────────────

    def _extract_file(
        self, file: Path, code_root: Path
    ) -> list[ExtractedInterface]:
        text = file.read_text(encoding="utf-8", errors="replace")
        if not _RE_IMPORT_FLASK.search(text):
            return []

        rel_path = relative_path(file, code_root)
        prefix_map = self._build_prefix_map(text)

        results: list[ExtractedInterface] = []
        results.extend(self._collect_route_decorators(
            text, prefix_map, rel_path,
        ))
        results.extend(self._collect_shortcut_decorators(
            text, prefix_map, rel_path,
        ))
        return results

    # ── decorator forms ──────────────────────────────────────────────

    def _collect_route_decorators(
        self,
        text: str,
        prefix_map: dict[str, str],
        rel_path: str,
    ) -> list[ExtractedInterface]:
        out: list[ExtractedInterface] = []
        for m in _RE_ROUTE_DECORATOR.finditer(text):
            obj = m.group(1)
            args = m.group(2)
            path_arg = _extract_first_string_arg(args)
            if path_arg is None:
                continue

            methods = _extract_methods_list(args) or ["GET"]   # Flask default
            prefix = prefix_map.get(obj, "")
            full_path = join_path(prefix, path_arg) or "/"

            handler, description = _find_handler_and_doc(text, m.end())
            if handler is None:
                continue
            line_number = text.count("\n", 0, m.start()) + 1
            for http_method in methods:
                out.append(ExtractedInterface(
                    http_method=http_method,
                    path=full_path,
                    handler_class=None,
                    handler_method=handler,
                    file_path=rel_path,
                    line_number=line_number,
                    description=description,
                ))
        return out

    def _collect_shortcut_decorators(
        self,
        text: str,
        prefix_map: dict[str, str],
        rel_path: str,
    ) -> list[ExtractedInterface]:
        out: list[ExtractedInterface] = []
        for m in _RE_SHORTCUT_DECORATOR.finditer(text):
            obj, method_name, args = m.group(1), m.group(2), m.group(3)
            path_arg = _extract_first_string_arg(args)
            if path_arg is None:
                continue
            prefix = prefix_map.get(obj, "")
            full_path = join_path(prefix, path_arg) or "/"
            handler, description = _find_handler_and_doc(text, m.end())
            if handler is None:
                continue
            line_number = text.count("\n", 0, m.start()) + 1
            out.append(ExtractedInterface(
                http_method=_HTTP_SHORTCUT_DECORATORS[method_name],
                path=full_path,
                handler_class=None,
                handler_method=handler,
                file_path=rel_path,
                line_number=line_number,
                description=description,
            ))
        return out

    # ── prefix bookkeeping ───────────────────────────────────────────

    @staticmethod
    def _build_prefix_map(text: str) -> dict[str, str]:
        ctor_prefix: dict[str, str] = {}
        for cm in _RE_BLUEPRINT_CONSTRUCTOR.finditer(text):
            name = cm.group(1)
            args = cm.group(2)
            p = _RE_URL_PREFIX_KW.search(args)
            ctor_prefix[name] = p.group(1) if p else ""

        mount_prefix: dict[str, str] = {}
        for im in _RE_REGISTER_BLUEPRINT.finditer(text):
            name = im.group(1)
            args = im.group(2) or ""
            p = _RE_URL_PREFIX_KW.search(args)
            if p:
                mount_prefix[name] = p.group(1)

        out: dict[str, str] = {}
        for name in set(ctor_prefix) | set(mount_prefix):
            mounted = mount_prefix.get(name, "")
            ctor = ctor_prefix.get(name, "")
            joined = join_path(mounted, ctor.lstrip("/") if ctor else "")
            out[name] = joined if joined != "/" else ""
        return out


# ── helpers reused by FastAPI extractor ──────────────────────────────


def _extract_methods_list(args: str) -> list[str]:
    m = _RE_METHODS_KW.search(args)
    if not m:
        return []
    inner = m.group(1)
    return [t.group(1).upper() for t in _RE_METHOD_TOKEN.finditer(inner)]


def _find_handler_and_doc(
    text: str, after_pos: int,
) -> tuple[str | None, str | None]:
    """Same shape as fastapi._find_handler_and_doc but tolerates Flask's
    `endpoint=...` patterns that interleave decorators."""
    window = text[after_pos : after_pos + 4000]
    pos = 0
    while pos < len(window):
        while pos < len(window) and window[pos] in " \t\r\n":
            pos += 1
        if pos >= len(window):
            return None, None
        if window[pos] == "#":
            nl = window.find("\n", pos)
            pos = nl + 1 if nl != -1 else len(window)
            continue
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
    sig_end = remaining.find(":", fm.end())
    if sig_end == -1:
        return name, None
    body = remaining[sig_end + 1:sig_end + 2001]
    body_stripped = body.lstrip(" \t\r\n")
    doc_match = _RE_DOCSTRING.match(body_stripped)
    if not doc_match:
        return name, None
    raw = doc_match.group(1).strip()
    first_para = raw.split("\n\n", 1)[0].strip()
    return name, first_para or None
