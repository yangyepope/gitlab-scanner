"""NestJS (Node TS/JS) interface extractor.

Walks a code root, finds every `*.{ts,tsx,js,jsx}` file that imports
`@nestjs/common` (or `@nestjs/core`), and extracts endpoint declarations:

  @Controller("/users")
  export class UserController {
    @Get(":id")
    findOne(@Param("id") id: string) { … }

    @Post()
    create(@Body() dto: CreateUserDto) { … }
  }

Decorators handled:
  @Get / @Post / @Put / @Delete / @Patch / @Options / @Head / @All

Path composition: `@Controller("/users")` is the class prefix; each
method decorator's argument is appended. Both are optional.

Handler class: the class name. Handler method: the method name.

Description: leading JSDoc above the method (same convention as Express
extractor).
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

from .._path_util import is_test_path, join_path, relative_path
from ..base import ExtractedInterface
from .express import _leading_jsdoc, _strip_quotes

logger = logging.getLogger(__name__)


_HTTP_METHODS = {
    "Get": "GET",
    "Post": "POST",
    "Put": "PUT",
    "Delete": "DELETE",
    "Patch": "PATCH",
    "Options": "OPTIONS",
    "Head": "HEAD",
    "All": "ANY",
}

_JS_EXTS = (".ts", ".tsx", ".js", ".jsx")

_RE_IMPORT_NESTJS = re.compile(
    r"""from\s+["']@nestjs/(?:common|core)["']""",
)

# @Controller("/path") OR @Controller() OR @Controller (bare)
_RE_CONTROLLER_DECORATOR = re.compile(
    r"""@Controller\s*(?:\(\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`]*`)?\s*(?:,[^)]*)?\))?""",
    re.DOTALL,
)

# class declaration
_RE_CLASS_DECL = re.compile(
    r"""\b(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+(\w+)""",
)

# Method decorator: @Get("/x"), @Post(), @Delete   (capture name + arg-string)
_RE_METHOD_DECORATOR = re.compile(
    r"""@(Get|Post|Put|Delete|Patch|Options|Head|All)\s*"""
    r"""(?:\(\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`]*`)?\s*\))?""",
    re.DOTALL,
)

# Method declaration: `name(args)` or `async name(args)`
_RE_METHOD_DECL = re.compile(
    r"""^\s*(?:public\s+|private\s+|protected\s+|async\s+|static\s+)*(\w+)\s*\(""",
    re.MULTILINE,
)


class NestJsExtractor:
    """Extracts NestJS-style endpoint declarations from a JS/TS code root."""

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
                        "nestjs extractor: failed %s: %s", f, exc,
                    )
                    continue
        return results

    # ── per-file ─────────────────────────────────────────────────────

    def _extract_file(
        self, file: Path, code_root: Path
    ) -> list[ExtractedInterface]:
        text = file.read_text(encoding="utf-8", errors="replace")
        if not _RE_IMPORT_NESTJS.search(text):
            return []

        rel_path = relative_path(file, code_root)
        results: list[ExtractedInterface] = []

        # Each @Controller marks the start of a controller block.
        for ctrl in _RE_CONTROLLER_DECORATOR.finditer(text):
            class_match = _RE_CLASS_DECL.search(text, ctrl.end())
            if not class_match:
                continue
            class_name = class_match.group(1)
            class_prefix = _strip_quotes(ctrl.group(1)) if ctrl.group(1) else ""

            # The controller body extends from after the class declaration
            # to the next @Controller or end of file. Cheap upper-bound
            # so we don't have to do brace counting.
            body_start = class_match.end()
            next_ctrl = _RE_CONTROLLER_DECORATOR.search(text, body_start)
            body_end = next_ctrl.start() if next_ctrl else len(text)
            body = text[body_start:body_end]

            for m in _RE_METHOD_DECORATOR.finditer(body):
                method_decorator = m.group(1)
                path_arg = _strip_quotes(m.group(2)) if m.group(2) else ""
                full_path = join_path(class_prefix, path_arg) or "/"

                handler_method = _find_following_method_name(
                    body, m.end()
                )
                if handler_method is None:
                    continue

                # Convert to absolute file pos for line/jsdoc
                abs_decorator_pos = body_start + m.start()
                line_number = text.count("\n", 0, abs_decorator_pos) + 1
                description = _leading_jsdoc(text, abs_decorator_pos)

                results.append(ExtractedInterface(
                    http_method=_HTTP_METHODS[method_decorator],
                    path=full_path,
                    handler_class=class_name,
                    handler_method=handler_method,
                    file_path=rel_path,
                    line_number=line_number,
                    description=description,
                ))
        return results


def _find_following_method_name(text: str, after_pos: int) -> str | None:
    """Skip subsequent decorators and find the method name."""
    window = text[after_pos : after_pos + 2000]
    pos = 0
    while pos < len(window):
        while pos < len(window) and window[pos] in " \t\r\n":
            pos += 1
        if pos >= len(window):
            return None
        if window[pos] == "@":
            depth = 0
            had_paren = False
            while pos < len(window):
                ch = window[pos]
                if ch == "(":
                    depth += 1
                    had_paren = True
                elif ch == ")":
                    depth -= 1
                pos += 1
                if had_paren and depth == 0:
                    break
                if not had_paren and ch in (" ", "\t", "\n"):
                    break
            continue
        if window[pos:pos + 2] == "//":
            nl = window.find("\n", pos)
            pos = nl + 1 if nl != -1 else len(window)
            continue
        if window[pos:pos + 2] == "/*":
            end = window.find("*/", pos)
            pos = end + 2 if end != -1 else len(window)
            continue
        break
    remaining = window[pos:]
    m = _RE_METHOD_DECL.match(remaining)
    if not m:
        return None
    name = m.group(1)
    # Skip JS keywords accidentally caught
    if name in ("if", "for", "while", "switch", "return", "throw",
                "new", "constructor"):
        return None
    return name
