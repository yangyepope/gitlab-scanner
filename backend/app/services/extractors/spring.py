"""Spring Boot (Java) interface extractor.

Walks a code root, finds every `*.java` file, and extracts endpoint
declarations from Spring annotations:

  @GetMapping  @PostMapping  @PutMapping  @DeleteMapping  @PatchMapping
  @RequestMapping  (with explicit `method=`)

Handles:
  - Class-level @RequestMapping path prefix (concatenated with method path)
  - Shorthand value syntax: @GetMapping("/users")
  - Explicit value=/path= syntax: @GetMapping(value = "/users")
  - Multi-method @RequestMapping: method = {RequestMethod.GET, RequestMethod.POST}
  - Path templates: /users/{id}
  - Multiple paths in one annotation: @GetMapping({"/users", "/v2/users"})
  - Only classes annotated with @RestController or @Controller
  - Qualified Java string constants: @GetMapping(OidcEndpoints.AUTHORIZE)
    is resolved by pre-scanning every `public static final String X = "...";`
    declaration in the source tree and substituting.

Pragmatic, not exhaustive — uses regex on the source text, not a full Java
parser. Common cases (~90%+) work cleanly; truly unresolvable forms
(string concatenation, static method calls, unqualified `import static`
identifiers) are skipped silently.
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

from .base import ExtractedInterface
from ._description import extract_description

logger = logging.getLogger(__name__)

# Canonical token for "all HTTP methods" — used when @RequestMapping has
# no explicit method= arg. Spring maps such a handler to every verb; we
# represent that as ONE interface row with method ANY rather than fanning
# out into 5 near-duplicate rows (GET/POST/PUT/DELETE/PATCH). Gin already
# uses "ANY"; express/nestjs normalized to match.
ANY_METHOD = "ANY"

# Mapping annotation → list of HTTP methods it implies.
MAPPING_ANNOTATIONS = {
    "GetMapping": ["GET"],
    "PostMapping": ["POST"],
    "PutMapping": ["PUT"],
    "DeleteMapping": ["DELETE"],
    "PatchMapping": ["PATCH"],
    # method-less @RequestMapping → single ANY row (see ANY_METHOD above).
    "RequestMapping": [ANY_METHOD],
}

CONTROLLER_ANNOTATIONS = ("@RestController", "@Controller")


# Pre-compiled regex used a lot below.
_RE_CONTROLLER = re.compile(
    r"^\s*@(?:RestController|Controller)\b", re.MULTILINE
)
_RE_CLASS_DECL = re.compile(
    r"^\s*(?:public\s+|abstract\s+|final\s+)*class\s+(\w+)", re.MULTILINE
)
_RE_PACKAGE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.MULTILINE)

# Match an annotation like @GetMapping("/users") or @RequestMapping(value="/x", method=POST)
_RE_MAPPING = re.compile(
    r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)"
    r"(?:\s*\(([^)]*)\))?",
    re.DOTALL,
)

# Each token in an annotation arg list — either a quoted string or a
# qualified identifier like `OidcEndpoints.BASE_PATH`.
_RE_PATH_TOKEN = re.compile(r'"([^"]*)"|(\w+)\.(\w+)')

# `public static final String NAME = "literal";` for the constant resolver.
_RE_CONST_DECL = re.compile(
    r'public\s+static\s+final\s+String\s+(\w+)\s*=\s*"([^"]*)"\s*;'
)


def _is_test_path(path: Path) -> bool:
    parts = path.parts
    if "test" in parts or "tests" in parts:
        return True
    return "src/test" in path.as_posix()


class SpringExtractor:
    """Extracts Spring-style endpoint declarations from a Java code root."""

    def extract(self, code_root: Path) -> list[ExtractedInterface]:
        const_map = self._build_constant_map(code_root)

        results: list[ExtractedInterface] = []
        for java_file in code_root.rglob("*.java"):
            if _is_test_path(java_file):
                continue
            try:
                results.extend(self._extract_file(java_file, code_root, const_map))
            except Exception as exc:
                logger.warning("spring extractor: failed %s: %s", java_file, exc)
                continue
        return results

    # ── constant resolver ─────────────────────────────────────────────

    @staticmethod
    def _build_constant_map(code_root: Path) -> dict[str, str]:
        """Pre-scan every `public static final String X = "literal";` in the
        source tree (excluding tests) and return `{"ClassName.X": "literal"}`.

        One public class per file (Java convention) is assumed. If two
        classes share a simple name, the last one wins — accepted noise.
        """
        const_re = _RE_CONST_DECL
        class_re = re.compile(r"\bclass\s+(\w+)")
        const_map: dict[str, str] = {}

        for java_file in code_root.rglob("*.java"):
            if _is_test_path(java_file):
                continue
            try:
                text = java_file.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            cm = class_re.search(text)
            if not cm:
                continue
            class_name = cm.group(1)
            for c in const_re.finditer(text):
                const_map[f"{class_name}.{c.group(1)}"] = c.group(2)
        return const_map

    # ── per-file ─────────────────────────────────────────────────────

    def _extract_file(
        self,
        file: Path,
        code_root: Path,
        const_map: dict[str, str],
    ) -> list[ExtractedInterface]:
        text = file.read_text(encoding="utf-8", errors="replace")

        if not _RE_CONTROLLER.search(text):
            return []

        class_name = self._extract_class_name(text)
        if class_name is None:
            return []

        package = self._extract_package(text) or ""
        fqn = f"{package}.{class_name}" if package else class_name

        class_decl_match = _RE_CLASS_DECL.search(text)
        class_decl_pos = class_decl_match.start() if class_decl_match else len(text)
        class_prefix = self._extract_class_prefix(text[:class_decl_pos], const_map)

        relative = self._relative_path(file, code_root)
        return self._find_method_mappings(
            text, class_decl_pos, class_prefix, fqn, str(relative), const_map
        )

    @staticmethod
    def _extract_class_name(text: str) -> str | None:
        m = _RE_CLASS_DECL.search(text)
        return m.group(1) if m else None

    @staticmethod
    def _extract_package(text: str) -> str | None:
        m = _RE_PACKAGE.search(text)
        return m.group(1) if m else None

    @staticmethod
    def _relative_path(file: Path, code_root: Path) -> Path:
        try:
            return file.relative_to(code_root)
        except ValueError:
            return file

    @staticmethod
    def _extract_class_prefix(
        class_header_text: str, const_map: dict[str, str]
    ) -> str:
        """Find @RequestMapping at class scope (i.e. before `class X {`).

        Returns "" if there is none or it cannot be resolved.
        """
        matches = list(_RE_MAPPING.finditer(class_header_text))
        if not matches:
            return ""
        request_mappings = [m for m in matches if m.group(1) == "RequestMapping"]
        if not request_mappings:
            return ""
        last = request_mappings[-1]
        args = last.group(2) or ""
        paths = _parse_paths_from_args(args, const_map)
        return paths[0] if paths else ""

    def _find_method_mappings(
        self,
        text: str,
        body_start: int,
        class_prefix: str,
        class_fqn: str,
        relative_path: str,
        const_map: dict[str, str],
    ) -> list[ExtractedInterface]:
        results: list[ExtractedInterface] = []
        for m in _RE_MAPPING.finditer(text, pos=body_start):
            annotation_name = m.group(1)
            args = m.group(2) or ""

            if annotation_name == "RequestMapping":
                methods = _parse_methods_from_args(args)
                if not methods:
                    methods = MAPPING_ANNOTATIONS["RequestMapping"]
            else:
                methods = MAPPING_ANNOTATIONS[annotation_name]

            paths = _parse_paths_from_args(args, const_map)
            if not paths:
                paths = [""]   # @PostMapping with no path = bound to class prefix

            handler_method = _find_following_method_name(text, m.end())
            if handler_method is None:
                continue

            line_number = text.count("\n", 0, m.start()) + 1
            description = extract_description(text, m.start())

            for http_method in methods:
                for sub_path in paths:
                    full_path = _join_path(class_prefix, sub_path)
                    results.append(ExtractedInterface(
                        http_method=http_method,
                        path=full_path or "/",
                        handler_class=class_fqn,
                        handler_method=handler_method,
                        file_path=relative_path,
                        line_number=line_number,
                        description=description,
                    ))
        return results


# ── Helpers ─────────────────────────────────────────────────────────


def _parse_paths_from_args(args: str, const_map: dict[str, str]) -> list[str]:
    """Pull path strings from annotation args.

    Handles:
        ()                                     → []
        ("/a")                                 → ["/a"]
        (value = "/a")                         → ["/a"]
        (path = "/a")                          → ["/a"]
        ({"/a", "/b"})                         → ["/a", "/b"]
        (value = {"/a", "/b"})                 → ["/a", "/b"]
        (value = "/a", method = GET)           → ["/a"]
        (OidcEndpoints.AUTHORIZE)              → ["/authorize"]
        ({OidcEndpoints.A, OidcEndpoints.B})   → resolved values
        (value = OidcEndpoints.AUTHORIZE)      → ["/authorize"]

    Unresolvable identifiers (no matching constant in const_map) are
    silently dropped — caller will fall back to class prefix only.
    """
    if not args.strip():
        return []

    # Identify the path-bearing segment.
    m = re.search(
        r"(?:value|path)\s*=\s*(\{[^}]*\}|\"[^\"]*\"|[\w.]+)", args
    )
    if m:
        segment = m.group(1)
    elif "method" in args:
        # method= present but no value/path: no path declared.
        return []
    else:
        segment = args

    paths: list[str] = []
    for tm in _RE_PATH_TOKEN.finditer(segment):
        if tm.group(1) is not None:
            paths.append(tm.group(1))
        else:
            qualified = f"{tm.group(2)}.{tm.group(3)}"
            resolved = const_map.get(qualified)
            if resolved is not None:
                paths.append(resolved)
            else:
                logger.debug(
                    "spring extractor: unresolved path token %s", qualified
                )
    return paths


_RE_METHOD_TOKEN = re.compile(
    r"RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE)"
)


def _parse_methods_from_args(args: str) -> list[str]:
    """Pull HTTP methods from `method = { RequestMethod.POST, ... }`."""
    if "method" not in args:
        return []
    methods = _RE_METHOD_TOKEN.findall(args)
    return list(dict.fromkeys(methods))  # dedup, preserve order


_RE_METHOD_DECL = re.compile(
    r"(?:public|private|protected|static|final|synchronized|abstract|default|\s)*"
    r"[\w<>,\[\]?\s.]+?"        # return type (allow generics, arrays)
    r"\s+(\w+)\s*\("            # method name (+ opening paren)
)


def _find_following_method_name(text: str, after_pos: int) -> str | None:
    """Look for the next Java method declaration after `after_pos`.

    Walks past any subsequent annotations, Javadoc, and comments.
    """
    window = text[after_pos : after_pos + 1500]

    pos = 0
    while pos < len(window):
        # Whitespace
        while pos < len(window) and window[pos].isspace():
            pos += 1
        if pos >= len(window):
            break
        # Annotation
        if window[pos] == "@":
            depth = 0
            while pos < len(window):
                ch = window[pos]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                pos += 1
                if depth == 0 and (pos >= len(window) or window[pos] in " \t\n@"):
                    break
            continue
        # Line comment
        if window[pos : pos + 2] == "//":
            nl = window.find("\n", pos)
            pos = nl + 1 if nl != -1 else len(window)
            continue
        # Block comment / javadoc
        if window[pos : pos + 2] == "/*":
            end = window.find("*/", pos)
            pos = end + 2 if end != -1 else len(window)
            continue
        break

    remaining = window[pos:]
    m = _RE_METHOD_DECL.match(remaining)
    if m:
        name = m.group(1)
        if name in ("if", "for", "while", "switch", "return", "throw", "new"):
            return None
        return name
    return None


def _join_path(prefix: str, path: str) -> str:
    """Join class prefix + method path, normalizing slashes."""
    prefix = prefix.rstrip("/")
    path = path.lstrip("/")
    if not prefix and not path:
        return ""
    if not prefix:
        return "/" + path
    if not path:
        return prefix if prefix.startswith("/") else "/" + prefix
    p = prefix if prefix.startswith("/") else "/" + prefix
    return p + "/" + path
