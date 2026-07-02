"""Express (Node JS/TS) interface extractor.

Walks a code root, finds every `*.{js,jsx,mjs,cjs,ts,tsx}` file that
imports Express, and extracts endpoint declarations:

  app.get("/users", handler)
  app.post("/users", h1, h2, handler)     ← last positional is the handler
  router.delete("/users/:id", handler)
  app.all("/x", handler)

Router base-path handling:

  const router = express.Router();
  app.use("/api", router);                ← prefix stacks on router routes

NestJS files (which also live in .ts) are skipped by checking for
`@nestjs/...` imports in NestJsExtractor's own guard — Express skips
files where the @nestjs decorators are clearly the real framework.

Handler class: None — Express handlers are typically named or anonymous
functions; class-based controllers in Express are rare and not Phase 1.
Handler method: variable name if `handler` is a named function, else
the function's own name (when inline `function name(req, res) {…}`),
else `(anonymous)`.
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

from .._path_util import is_test_path, join_path, relative_path
from ..base import ExtractedInterface

logger = logging.getLogger(__name__)


_HTTP_METHODS = {
    "get": "GET",
    "post": "POST",
    "put": "PUT",
    "delete": "DELETE",
    "patch": "PATCH",
    "options": "OPTIONS",
    "head": "HEAD",
    "all":  "ANY",         # Express's catch-all (canonical ANY token)
}

_JS_EXTS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")


_RE_IMPORT_EXPRESS = re.compile(
    r"""(?:from\s+["']express["']|require\(\s*["']express["']\s*\))""",
)

# Heuristic: if file imports @nestjs/common AND uses @Controller decorator,
# this is a NestJS file — skip in Express extractor.
_RE_IMPORT_NESTJS = re.compile(
    r"""from\s+["']@nestjs/[\w-]+["']""",
)
_RE_NESTJS_DECORATOR = re.compile(r"""@Controller\b""")


# Start of a route call: app.METHOD( …  (we then walk balanced parens)
_RE_ROUTE_CALL_START = re.compile(
    r"""\b(\w+)\s*\.\s*(get|post|put|delete|patch|options|head|all)\s*\(""",
)

# `const x = express.Router()` / `const x = Router()` (when Router is imported)
_RE_ROUTER_CONSTRUCTOR = re.compile(
    r"""\b(?:const|let|var)\s+(\w+)\s*=\s*(?:express\s*\.\s*)?Router\s*\(\s*\)""",
)

# app.use("/api", router) — captures (mount, router)
_RE_USE_ROUTER = re.compile(
    r"""\b\w+\s*\.\s*use\s*\(\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`]*`)\s*,\s*(\w+)\s*\)""",
)

# JSDoc block `/** … */` preceding a node (no other content in between)
_RE_JSDOC_BLOCK = re.compile(
    r"""/\*\*(.*?)\*/\s*$""", re.DOTALL,
)

# Identifier (handler name pulled from last positional arg, simple form)
_RE_TRAILING_IDENT = re.compile(r"""(?:^|,)\s*(\w+)\s*$""")


class ExpressExtractor:
    """Extracts Express-style endpoint declarations from a JS/TS code root."""

    def extract(self, code_root: Path) -> list[ExtractedInterface]:
        results: list[ExtractedInterface] = []
        for ext in _JS_EXTS:
            for f in code_root.rglob(f"*{ext}"):
                if is_test_path(
                    f.relative_to(code_root) if f.is_absolute() else f
                ):
                    continue
                try:
                    results.extend(self._extract_file(f, code_root))
                except Exception as exc:
                    logger.warning(
                        "express extractor: failed %s: %s", f, exc,
                    )
                    continue
        return results

    # ── per-file ─────────────────────────────────────────────────────

    def _extract_file(
        self, file: Path, code_root: Path
    ) -> list[ExtractedInterface]:
        text = file.read_text(encoding="utf-8", errors="replace")
        if not _RE_IMPORT_EXPRESS.search(text):
            return []
        # Skip files that are clearly NestJS even though they import express
        # transitively (NestJS bootstraps Express under the hood).
        if (_RE_IMPORT_NESTJS.search(text)
                and _RE_NESTJS_DECORATOR.search(text)):
            return []

        rel_path = relative_path(file, code_root)
        # Build {router_var: prefix} — Express routers can be mounted multiple
        # times; we keep the LAST mount we see, matching Express behavior.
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
            description = _leading_jsdoc(text, m.start())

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
        # Track which variable names are routers (so we don't pick up
        # `app.use("/static", express.static(...))` as a mount-prefix
        # — `express.static(...)` won't be an identifier).
        routers: set[str] = set()
        for m in _RE_ROUTER_CONSTRUCTOR.finditer(text):
            routers.add(m.group(1))

        prefix_map: dict[str, str] = {}
        for m in _RE_USE_ROUTER.finditer(text):
            prefix_quoted = m.group(1)
            router_name = m.group(2)
            if router_name not in routers:
                continue
            prefix = _strip_quotes(prefix_quoted) or ""
            prefix_map[router_name] = prefix
        return prefix_map


# ── helpers ──────────────────────────────────────────────────────────


def _strip_quotes(quoted: str) -> str | None:
    if not quoted:
        return None
    if (quoted.startswith('"') and quoted.endswith('"')) or \
       (quoted.startswith("'") and quoted.endswith("'")) or \
       (quoted.startswith("`") and quoted.endswith("`")):
        return quoted[1:-1]
    return None


def _scan_balanced(text: str, start: int) -> str | None:
    """Return the content between matching `(` and `)`, with `(` already
    consumed up to `start`. Tracks string/template literal nesting so
    embedded `)` characters don't terminate the scan early. Returns
    None if the scan walks past EOF without finding the matching close.
    """
    depth = 1
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            # Walk to end of string, respecting \ escapes
            quote = ch
            i += 1
            while i < n and text[i] != quote:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
            i += 1
            continue
        if ch == "`":
            # Template literal — embedded ${...} is itself a balanced
            # context. Simple skip-to-backtick is good enough for our
            # use case (path arg is rarely a template).
            i += 1
            while i < n and text[i] != "`":
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[start:i]
            i += 1
            continue
        i += 1
    return None


def _split_first_arg(args_str: str) -> tuple[str | None, str]:
    """Split arg-list into (first_arg, rest) at the first top-level comma.

    Respects quotes and nested parens. Returns (None, "") if no quoted
    string is found at the start.
    """
    args_str = args_str.lstrip()
    if not args_str:
        return None, ""

    # First arg must be a quoted string for it to be a valid route path.
    if args_str[0] not in ("'", '"', "`"):
        return None, ""
    quote = args_str[0]
    i = 1
    n = len(args_str)
    while i < n:
        if args_str[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if args_str[i] == quote:
            first = args_str[:i + 1]
            rest = args_str[i + 1:]
            # Skip the comma after the path arg
            rest = rest.lstrip()
            if rest.startswith(","):
                rest = rest[1:]
            return first, rest
        i += 1
    return None, ""


def _last_handler_arg(rest: str) -> str | None:
    """Return the last top-level positional arg if it's a bare identifier
    (or member expression like `obj.handler`). Arrow functions / inline
    functions / template literals → None (anonymous handler)."""
    # Split top-level args by walking with brace/paren depth tracking
    args: list[str] = []
    buf: list[str] = []
    depth = 0
    i = 0
    n = len(rest)
    while i < n:
        ch = rest[i]
        if ch in ('"', "'"):
            quote = ch
            buf.append(ch)
            i += 1
            while i < n and rest[i] != quote:
                if rest[i] == "\\" and i + 1 < n:
                    buf.append(rest[i:i + 2])
                    i += 2
                    continue
                buf.append(rest[i])
                i += 1
            if i < n:
                buf.append(rest[i])
                i += 1
            continue
        if ch == "`":
            buf.append(ch)
            i += 1
            while i < n and rest[i] != "`":
                if rest[i] == "\\" and i + 1 < n:
                    buf.append(rest[i:i + 2])
                    i += 2
                    continue
                buf.append(rest[i])
                i += 1
            if i < n:
                buf.append(rest[i])
                i += 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        args.append(tail)

    if not args:
        return None
    last = args[-1].strip()
    # Bare identifier or dotted reference (e.g. `obj.handler`).
    if re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", last):
        return last
    return None


def _leading_jsdoc(text: str, before: int) -> str | None:
    """Return JSDoc immediately preceding pos `before`, if any.

    Searches backwards over whitespace + decorators for a `/** … */`
    block. Only the first paragraph of plain text inside is returned.
    """
    # Walk back over whitespace
    pos = before - 1
    while pos > 0 and text[pos] in " \t\r\n":
        pos -= 1
    # Look for `*/` ending right at `pos`
    if pos < 2 or text[pos - 1:pos + 1] != "*/":
        return None
    # Find matching `/**`
    start = text.rfind("/**", 0, pos)
    if start == -1:
        return None
    block = text[start:pos + 1]
    # Strip block markers + leading `* ` per line
    inner = block[3:-2]
    lines = []
    for line in inner.splitlines():
        stripped = line.strip()
        if stripped.startswith("*"):
            stripped = stripped[1:].lstrip()
        # Skip @tag lines (e.g. @param, @returns) — focus on prose
        if stripped.startswith("@"):
            continue
        lines.append(stripped)
    # Join paragraph + return first non-empty paragraph
    paragraphs: list[list[str]] = [[]]
    for line in lines:
        if not line:
            if paragraphs[-1]:
                paragraphs.append([])
        else:
            paragraphs[-1].append(line)
    for p in paragraphs:
        if p:
            return " ".join(p).strip() or None
    return None
