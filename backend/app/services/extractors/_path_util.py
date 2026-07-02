"""Shared utilities for cross-language extractors.

Conventions encoded here:
  - `is_test_path` — directory / filename patterns considered test code
    across languages. Test files are excluded from extraction so they
    don't pollute the interface inventory with fixture endpoints.
  - `join_path`     — URL prefix + sub-path joining; same algorithm Spring
    uses, generalized so all framework extractors stay byte-identical.
  - `relative_path` — repo-relative path with fallback when `relative_to`
    fails (e.g. symlinks pointing outside `code_root`).
"""
from __future__ import annotations

from pathlib import Path

# Directory segments that universally mark test code across languages.
# Conservative — we'd rather miss a few endpoint declarations in test
# directories than mis-classify production code.
_TEST_SEGMENTS = {
    "test", "tests",                  # generic
    "__tests__", "__test__",          # JS / Python convention
    "spec", "specs",                  # JS testing
    "e2e",                            # end-to-end suites
    "testdata", "test_data",          # Go fixtures
}

_TEST_FILENAME_PREFIXES = ("test_",)
_TEST_FILENAME_SUFFIXES = (
    ".test.js", ".test.jsx", ".test.ts", ".test.tsx",
    ".spec.js", ".spec.jsx", ".spec.ts", ".spec.tsx",
    "_test.go",
    "_test.py",
)


def is_test_path(path: Path) -> bool:
    """Return True if `path` looks like test code by directory or filename."""
    parts = set(path.parts)
    if parts & _TEST_SEGMENTS:
        return True
    name = path.name
    if name.startswith(_TEST_FILENAME_PREFIXES):
        return True
    if any(name.endswith(suf) for suf in _TEST_FILENAME_SUFFIXES):
        return True
    return False


def relative_path(file: Path, code_root: Path) -> str:
    """POSIX-style repo-relative path; falls back to absolute."""
    try:
        return file.relative_to(code_root).as_posix()
    except ValueError:
        return file.as_posix()


def join_path(prefix: str, sub: str) -> str:
    """Concatenate URL prefix + sub-path, normalizing slashes.

    Mirrors Spring's `_join_path` so all framework extractors emit paths
    in the same shape. Inputs may or may not start with `/`; output
    always starts with `/` unless both are empty.
    """
    prefix = prefix.rstrip("/")
    sub = sub.lstrip("/")
    if not prefix and not sub:
        return ""
    if not prefix:
        return "/" + sub
    if not sub:
        return prefix if prefix.startswith("/") else "/" + prefix
    p = prefix if prefix.startswith("/") else "/" + prefix
    return p + "/" + sub
