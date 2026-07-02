"""LLM-assisted interface extraction gap-fill.

Regex extractors (spring.py etc.) are the precise, fast, zero-cost path.
They miss non-standard routing though: inherited base-controller mappings,
custom routing annotations, programmatic registration, WebFlux
RouterFunction. This module runs an LLM over ONLY the suspicious-gap files
to recover those, then merges results into the regex set (regex wins on
conflict).

Cost is bounded by candidate-file selection (not interface count): on a
standard Spring repo the gap set is near-empty, so cost ≈ 0. Off by default
(LLM_EXTRACTION_GAPFILL_ENABLED).
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

from app.core.config import settings
from app.services.extractors.base import ExtractedInterface

logger = logging.getLogger(__name__)

# Files worth an LLM look when regex came up empty for them.
_CONTROLLER_RE = re.compile(r"@(RestController|Controller)\b")
# Router-style / programmatic registration signatures the regex extractors
# don't model.
_ROUTER_RE = re.compile(
    r"\b(RouterFunction|RequestMappingHandlerMapping|registerMapping|"
    r"route\s*\(|ServerResponse|RouterFunctions)\b"
)

# Source extensions we bother scanning.
_SRC_EXT = (".java", ".kt")


def select_candidate_files(
    code_root: Path,
    *,
    regex_interfaces: list[ExtractedInterface],
    max_files: int,
) -> list[Path]:
    """Deterministic, zero-LLM. Returns files that look like they declare
    routes the regex pass missed:

      - files containing @Controller/@RestController but for which the
        regex produced ZERO interfaces (blind spot: inherited/custom),
      - files with router-registration signatures.
    """
    # Which files did regex already cover?
    covered = {
        i.file_path for i in regex_interfaces if i.file_path
    }
    candidates: list[Path] = []
    for p in sorted(code_root.rglob("*")):
        if p.suffix not in _SRC_EXT or not p.is_file():
            continue
        rel = str(p.relative_to(code_root))
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        is_controller = bool(_CONTROLLER_RE.search(text))
        is_router = bool(_ROUTER_RE.search(text))
        if not (is_controller or is_router):
            continue
        # Controller already fully covered by regex → skip.
        if is_controller and not is_router and rel in covered:
            continue
        candidates.append(p)
        if len(candidates) >= max_files:
            logger.warning(
                "gapfill: candidate cap %d hit — %d+ files match; "
                "remaining skipped (raise LLM_EXTRACTION_MAX_FILES)",
                max_files, len(candidates),
            )
            break
    return candidates


def merge_interfaces(
    regex: list[ExtractedInterface],
    llm: list[ExtractedInterface],
) -> list[ExtractedInterface]:
    """Merge, deduped by (http_method, path). Regex wins on conflict — the
    LLM only contributes keys the regex pass didn't already produce."""
    seen = {(i.http_method, i.path) for i in regex}
    merged = list(regex)
    added = 0
    for i in llm:
        key = (i.http_method, i.path)
        if key in seen:
            continue
        seen.add(key)
        merged.append(i)
        added += 1
    if added:
        logger.info("gapfill: LLM added %d interface(s) regex missed", added)
    return merged


_SYSTEM_PROMPT = """You extract HTTP API endpoints from a single source file.
Output STRICT JSON only — an object with one key "endpoints", a list of:
  {"http_method": "GET|POST|PUT|DELETE|PATCH|ANY",
   "path": "/full/url/path",
   "handler_class": "<class name or null>",
   "handler_method": "<method name or null>",
   "line_number": <int or null>}

Include routes declared via inheritance, custom annotations, or programmatic
router registration. Use "ANY" when no HTTP method is specified. Produce the
FULL path (concatenate class-level prefix + method path). If the file
declares no endpoints, return {"endpoints": []}. No prose, no fences."""


class LLMInterfaceGapFiller:
    def __init__(self, *, client=None, model: str | None = None,
                 max_files: int | None = None,
                 max_file_chars: int | None = None) -> None:
        from app.services.engines.ai.client import build_ai_client
        self.client = client or build_ai_client(
            model=model or settings.LLM_EXTRACTION_MODEL,
        )
        self._max_files = max_files or settings.LLM_EXTRACTION_MAX_FILES
        self._max_file_chars = max_file_chars or settings.LLM_EXTRACTION_MAX_FILE_CHARS

    async def gapfill(
        self,
        code_root: Path,
        *,
        regex_interfaces: list[ExtractedInterface],
    ) -> list[ExtractedInterface]:
        """Returns ONLY the LLM-discovered interfaces (caller merges).
        Never raises for content reasons — returns [] on any failure."""
        if not self.client.is_configured():
            return []
        candidates = select_candidate_files(
            code_root, regex_interfaces=regex_interfaces, max_files=self._max_files,
        )
        if not candidates:
            return []
        logger.info("gapfill: %d candidate file(s) for LLM extraction", len(candidates))

        out: list[ExtractedInterface] = []
        for p in candidates:
            rel = str(p.relative_to(code_root))
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")[: self._max_file_chars]
            except OSError:
                continue
            result = await self.client.complete(
                system=_SYSTEM_PROMPT,
                user=f"`{rel}`\n\n```\n{text}\n```",
            )
            if result.failed:
                logger.warning("gapfill: LLM failed for %s: %s", rel, result.failure_reason)
                continue
            out.extend(_parse_endpoints(result.text, rel))
        return out


def _parse_endpoints(text: str, rel: str) -> list[ExtractedInterface]:
    from app.services.engines.ai.client import parse_json_response
    parsed = parse_json_response(text)
    if not isinstance(parsed, dict):
        return []
    raw = parsed.get("endpoints")
    if not isinstance(raw, list):
        return []
    out: list[ExtractedInterface] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        method = item.get("http_method")
        path = item.get("path")
        if not method or not path:
            continue
        out.append(ExtractedInterface(
            http_method=str(method).upper(),
            path=str(path),
            handler_class=item.get("handler_class"),
            handler_method=item.get("handler_method"),
            file_path=rel,
            line_number=item.get("line_number"),
            description=None,
            extraction_source="llm",
        ))
    return out
