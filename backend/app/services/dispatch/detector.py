"""Language Detector — identifies which languages are present in a code root.

Implements ADR-0015 §2 with the dual strategy decided in that ADR:
  1. Manifest-declared language wins when present (explicit intent).
  2. Otherwise heuristic detection by file extension + build files.

We do NOT depend on `github-linguist` (Ruby library) to keep deps minimal.
The heuristic version is good enough for "is this service primarily Java
or Python or Go?" — the kind of question we need answered for dispatch.

If a more accurate classification matters later, swap the heuristic for a
real Linguist call (subprocess or a Python port) without changing this
module's public API.
"""
from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)


# Map file extension → language tag. Lowercase, no leading dot.
_EXT_TO_LANG: dict[str, str] = {
    "java":   "java",
    "kt":     "kotlin",
    "kts":    "kotlin",
    "scala":  "scala",
    "py":     "python",
    "pyi":    "python",
    "js":     "javascript",
    "mjs":    "javascript",
    "cjs":    "javascript",
    "jsx":    "javascript",
    "ts":     "typescript",
    "tsx":    "typescript",
    "go":     "go",
    "rs":     "rust",
    "rb":     "ruby",
    "php":    "php",
    "cs":     "csharp",
    "c":      "c",
    "cpp":    "cpp",
    "cc":     "cpp",
    "cxx":    "cpp",
    "h":      "c",        # ambiguous but most often C
    "hpp":    "cpp",
    "swift":  "swift",
}

# Build / manifest files that strongly identify an ecosystem even if there
# are zero source files yet (e.g. an empty repo with just pom.xml is Java).
_BUILD_FILE_TO_LANG: dict[str, str] = {
    "pom.xml":          "java",
    "build.gradle":     "java",
    "build.gradle.kts": "kotlin",
    "package.json":     "javascript",     # JS until proven TS
    "tsconfig.json":    "typescript",
    "go.mod":           "go",
    "Cargo.toml":       "rust",
    "Gemfile":          "ruby",
    "composer.json":    "php",
    "requirements.txt": "python",
    "pyproject.toml":   "python",
    "setup.py":         "python",
    "Pipfile":          "python",
    "*.csproj":         "csharp",   # glob-matched separately
}

# Directories we never recurse into when sampling files.
_SKIP_DIRS = {
    ".git", ".idea", ".vscode", "node_modules", "target", "build",
    "dist", "vendor", ".gradle", ".m2", "__pycache__", "venv", ".venv",
    "site-packages",
}

# Max files to sample for language detection. Speed cap.
_MAX_FILES_SAMPLED = 5000


@dataclass(frozen=True)
class LanguageStats:
    """One language's presence in a code root."""

    language: str
    file_count: int
    total_bytes: int


@dataclass(frozen=True)
class DetectionResult:
    languages: tuple[LanguageStats, ...]
    primary: str | None             # the language with most bytes; None if empty
    declared: str | None            # what the manifest said (if anything)

    def has(self, language: str) -> bool:
        return any(s.language == language for s in self.languages)


def detect_languages(
    code_root: Path,
    *,
    declared: str | None = None,
) -> DetectionResult:
    """Walk `code_root` and figure out which languages are present.

    Args:
      code_root: pulled source directory
      declared:  optional language declared in manifest (`Service.language`).
                 If set and matches a language we detect, that's the primary.
                 If set but no source files of that language found, it's
                 still returned in the result with file_count=0 (so the
                 dispatch layer can still try to extract).

    Returns DetectionResult with per-language stats + primary + declared.
    """
    counts: dict[str, int] = {}
    bytes_count: dict[str, int] = {}
    files_sampled = 0

    if not code_root.exists() or not code_root.is_dir():
        return DetectionResult(languages=(), primary=None, declared=declared)

    # 1. Build-file fast-path — if a known build file exists at root, mark
    #    that language as present even if file_count ends up 0.
    build_langs: set[str] = set()
    for entry in code_root.iterdir():
        if entry.is_file():
            name = entry.name
            lang = _BUILD_FILE_TO_LANG.get(name)
            if lang is not None:
                build_langs.add(lang)
            elif name.endswith(".csproj"):
                build_langs.add("csharp")

    # 2. File extension sampling
    for path in _walk(code_root):
        if files_sampled >= _MAX_FILES_SAMPLED:
            logger.debug(
                "language detector: hit %d file sample cap at %s",
                _MAX_FILES_SAMPLED, code_root,
            )
            break
        if not path.is_file():
            continue
        ext = path.suffix.lstrip(".").lower()
        lang = _EXT_TO_LANG.get(ext)
        if lang is None:
            continue
        files_sampled += 1
        counts[lang] = counts.get(lang, 0) + 1
        try:
            bytes_count[lang] = bytes_count.get(lang, 0) + path.stat().st_size
        except OSError:
            pass   # stat failure; count file but skip bytes

    # 3. Merge build-file-only languages with 0 file-count
    for lang in build_langs:
        counts.setdefault(lang, 0)
        bytes_count.setdefault(lang, 0)

    if not counts:
        return DetectionResult(languages=(), primary=None, declared=declared)

    # 4. Pick primary
    if declared and declared in counts:
        primary = declared
    elif declared and declared not in counts:
        # Manifest claims a language we didn't detect — trust it anyway
        # (manifest is human intent) but the language stats will be 0.
        primary = declared
        counts.setdefault(declared, 0)
        bytes_count.setdefault(declared, 0)
    else:
        primary = max(bytes_count, key=lambda k: (bytes_count[k], counts[k]))

    stats = tuple(
        LanguageStats(language=lang, file_count=counts[lang],
                      total_bytes=bytes_count.get(lang, 0))
        for lang in sorted(counts.keys())
    )

    return DetectionResult(languages=stats, primary=primary, declared=declared)


def _walk(root: Path) -> Iterable[Path]:
    """rglob-like walk that skips noisy dirs (node_modules, etc)."""
    stack: list[Path] = [root]
    while stack:
        d = stack.pop()
        try:
            entries = list(d.iterdir())
        except (OSError, PermissionError):
            continue
        for e in entries:
            if e.is_dir():
                if e.name in _SKIP_DIRS:
                    continue
                stack.append(e)
            else:
                yield e
