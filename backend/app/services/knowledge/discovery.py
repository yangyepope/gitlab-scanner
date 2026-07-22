"""Discovery of dev-authored business-context markdown for a service.

See docs/adr/0011-business-knowledge-via-claude-md.md.

Two layers:

1. **Convention** (always ingested, no AI needed):
   - `<service-root>/CLAUDE.md`
   - `<service-root>/docs/ai/**/*.md`

2. **AI fallback** (KB-5 — added separately): any other `.md` file in the
   service root gets classified by AI as `ai_context | user_doc | ops_doc
   | skip`; only `ai_context` is ingested.

`<service-root>` is resolved as `code_root / service.path_in_repo` so the
discovery covers multi-repo, monorepo, and hybrid layouts uniformly.
"""
from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

logger = logging.getLogger(__name__)

# Files larger than this are skipped (probably not human-written context).
MAX_DOC_BYTES = 1_000_000  # ~1 MB


@dataclass
class DiscoveredDoc:
    """A markdown doc selected for ingestion."""

    doc_path: str                                     # relative to service root
    content: str                                      # raw markdown text
    content_hash: str                                 # SHA-256 of `content`
    source: Literal["convention", "ai_detected", "manual"]

    # Knowledge kind (FEAT-018): ai_context | user_doc | ops_doc. Convention
    # docs are tagged ai_context (they're authoritative AI context). Only
    # ai_context is fed to the AI scan; the rest are stored for visibility.
    classification: str | None = None

    # Only populated for ai_detected:
    classification_reason: str | None = None
    classifier_prompt_version: str | None = None


@dataclass
class MdCandidate:
    """An `.md` file we found but didn't take by convention — input to AI classifier."""

    doc_path: str                                     # relative to service root
    content: str
    content_hash: str


@dataclass
class DiscoveryResult:
    """Output of one service-root scan."""

    convention_docs: list[DiscoveredDoc] = field(default_factory=list)
    candidates: list[MdCandidate] = field(default_factory=list)

    # Diagnostics
    skipped_too_large: list[str] = field(default_factory=list)
    skipped_unreadable: list[str] = field(default_factory=list)


class KnowledgeDocDiscoverer:
    """Walks a service root and pulls out markdown candidates for ingestion."""

    CONVENTION_FILES = ("CLAUDE.md",)
    CONVENTION_DIRS = ("docs/ai",)

    def discover(
        self,
        code_root: Path,
        path_in_repo: str = ".",
    ) -> DiscoveryResult:
        """Find all markdown candidates under the service root.

        Args:
          code_root:     absolute path of the pulled source tree
          path_in_repo:  service subdirectory inside the repo (".",
                         "services/tap", etc.) — from Service.path_in_repo

        Returns:
          DiscoveryResult with convention docs already finalized, and
          unclassified candidates for the AI fallback step.
        """
        service_root = self._resolve_service_root(code_root, path_in_repo)
        if not service_root.exists() or not service_root.is_dir():
            logger.warning(
                "knowledge discovery: service root does not exist: %s",
                service_root,
            )
            return DiscoveryResult()

        result = DiscoveryResult()
        consumed_paths: set[Path] = set()

        # 1. CLAUDE.md at root
        for filename in self.CONVENTION_FILES:
            p = service_root / filename
            if p.is_file():
                doc = self._read_as_convention_doc(p, service_root, result)
                if doc:
                    result.convention_docs.append(doc)
                    consumed_paths.add(p.resolve())

        # 2. docs/ai/**/*.md
        for subdir in self.CONVENTION_DIRS:
            ai_dir = service_root / subdir
            if not ai_dir.is_dir():
                continue
            for p in sorted(ai_dir.rglob("*.md")):
                if not p.is_file():
                    continue
                doc = self._read_as_convention_doc(p, service_root, result)
                if doc:
                    result.convention_docs.append(doc)
                    consumed_paths.add(p.resolve())

        # 3. Other .md files in the service root → candidates for AI classifier
        for p in sorted(service_root.rglob("*.md")):
            if not p.is_file():
                continue
            if p.resolve() in consumed_paths:
                continue
            if self._is_excluded_path(p, service_root):
                continue
            cand = self._read_as_candidate(p, service_root, result)
            if cand:
                result.candidates.append(cand)

        return result

    # ── internals ─────────────────────────────────────────────────

    @staticmethod
    def _resolve_service_root(code_root: Path, path_in_repo: str) -> Path:
        """Resolve `code_root / path_in_repo` defensively.

        Path traversal (`..`) and absolute paths in `path_in_repo` are
        rejected — we keep the resolved root inside `code_root` no matter
        what's in the manifest.
        """
        normalized = path_in_repo.strip().lstrip("/").rstrip("/")
        if not normalized or normalized == ".":
            return code_root.resolve()
        candidate = (code_root / normalized).resolve()
        try:
            candidate.relative_to(code_root.resolve())
        except ValueError:
            logger.warning(
                "knowledge discovery: path_in_repo %r escapes code_root %s; "
                "falling back to code_root", path_in_repo, code_root,
            )
            return code_root.resolve()
        return candidate

    def _read_as_convention_doc(
        self,
        path: Path,
        service_root: Path,
        result: DiscoveryResult,
    ) -> DiscoveredDoc | None:
        content = self._safe_read(path, service_root, result)
        if content is None:
            return None
        rel = self._rel_to_root(path, service_root)
        return DiscoveredDoc(
            doc_path=rel,
            content=content,
            content_hash=hashlib.sha256(content.encode("utf-8")).hexdigest(),
            source="convention",
            classification="ai_context",
        )

    def _read_as_candidate(
        self,
        path: Path,
        service_root: Path,
        result: DiscoveryResult,
    ) -> MdCandidate | None:
        content = self._safe_read(path, service_root, result)
        if content is None:
            return None
        rel = self._rel_to_root(path, service_root)
        return MdCandidate(
            doc_path=rel,
            content=content,
            content_hash=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        )

    def _safe_read(
        self, path: Path, service_root: Path, result: DiscoveryResult
    ) -> str | None:
        rel = self._rel_to_root(path, service_root)
        try:
            size = path.stat().st_size
        except OSError as exc:
            logger.debug("knowledge discovery: stat failed %s: %s", path, exc)
            result.skipped_unreadable.append(rel)
            return None
        if size > MAX_DOC_BYTES:
            logger.warning(
                "knowledge discovery: %s (%d bytes) exceeds %d, skipped",
                rel, size, MAX_DOC_BYTES,
            )
            result.skipped_too_large.append(rel)
            return None
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            logger.debug("knowledge discovery: read failed %s: %s", path, exc)
            result.skipped_unreadable.append(rel)
            return None

    @staticmethod
    def _rel_to_root(path: Path, service_root: Path) -> str:
        try:
            return path.relative_to(service_root).as_posix()
        except ValueError:
            return path.as_posix()

    @staticmethod
    def _is_excluded_path(path: Path, service_root: Path) -> bool:
        """Filter out paths that should never be considered for AI fallback.

        Vendored dependencies, build output, IDE caches — these are noise
        and waste the AI classifier's tokens.
        """
        try:
            rel_parts = path.relative_to(service_root).parts
        except ValueError:
            return True
        excluded = {
            "node_modules", "target", "build", "dist", ".git",
            ".idea", ".vscode", "vendor", ".gradle", ".m2",
            "__pycache__", "venv", ".venv", "site-packages",
        }
        return any(part in excluded for part in rel_parts)
