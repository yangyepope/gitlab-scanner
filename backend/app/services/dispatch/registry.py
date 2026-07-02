"""ExtractorRegistry — dispatch (language, framework) → Extractor.

Implements ADR-0015 §2: any Extractor can be registered by `(lang, framework)`
key; `dispatch_for(detection)` returns the list of extractors to run for a
given language detection result.

Phase 1 registers:
  - java/spring  → SpringExtractor
  - java/feign   → FeignExtractor

Future extractors (FastAPI / Flask / Express / NestJS / Gin) plug in
the same way — single `register()` call, no architecture change.
"""
from __future__ import annotations

import logging
from typing import Callable, Iterable

from app.services.extractors import (
    ExpressExtractor,
    Extractor,
    FastApiExtractor,
    FeignExtractor,
    FlaskExtractor,
    GinExtractor,
    NestJsExtractor,
    SpringExtractor,
)

from .detector import DetectionResult

logger = logging.getLogger(__name__)


class ExtractorRegistry:
    """Map (language, framework) → Extractor instance.

    Keys are strings like "java/spring", "python/fastapi", etc. The first
    segment is the language; matching is done on the language segment
    against detected languages.

    Multiple extractors per language are normal (Java has Spring + Feign).
    """

    def __init__(self) -> None:
        self._extractors: dict[str, Extractor] = {}

    def register(self, key: str, extractor: Extractor) -> None:
        if "/" not in key:
            raise ValueError(
                f"registry key must be 'language/framework' format, got {key!r}"
            )
        if key in self._extractors:
            logger.warning(
                "ExtractorRegistry: overwriting existing extractor at %s", key
            )
        self._extractors[key] = extractor

    def unregister(self, key: str) -> None:
        self._extractors.pop(key, None)

    def keys(self) -> list[str]:
        return sorted(self._extractors)

    def dispatch_for(
        self, detection: DetectionResult
    ) -> list[tuple[str, Extractor]]:
        """Return [(key, extractor), ...] to run for this detection result.

        An extractor at key `lang/framework` is included if `lang` is one
        of the detected languages (or the declared language).
        """
        detected_langs = {s.language for s in detection.languages}
        if detection.declared:
            detected_langs.add(detection.declared)

        chosen: list[tuple[str, Extractor]] = []
        for key, extractor in sorted(self._extractors.items()):
            lang = key.split("/", 1)[0]
            if lang in detected_langs:
                chosen.append((key, extractor))
        return chosen

    def unsupported_languages(
        self, detection: DetectionResult
    ) -> list[str]:
        """Detected languages with no registered extractor — for warning log.

        Per ADR-0015 §2 graceful degradation: these languages aren't blocked
        from scanning; they just don't get per-interface AI (since no
        extractor produced an interface inventory for them).
        """
        registered_langs = {key.split("/", 1)[0] for key in self._extractors}
        detected_langs = {s.language for s in detection.languages}
        return sorted(detected_langs - registered_langs)


# ── Default registry — used by RealScanner ──────────────────────────


def build_default_registry() -> ExtractorRegistry:
    """Construct the registry with all built-in extractors."""
    r = ExtractorRegistry()
    # Java
    r.register("java/spring", SpringExtractor())
    r.register("java/feign", FeignExtractor())
    # Python
    r.register("python/fastapi", FastApiExtractor())
    r.register("python/flask", FlaskExtractor())
    # JavaScript / TypeScript — both extractors apply to both languages;
    # the dispatch is on language only, so register once per (lang, fw)
    # pairing so either language detection triggers the run.
    r.register("javascript/express", ExpressExtractor())
    r.register("javascript/nestjs", NestJsExtractor())
    r.register("typescript/express", ExpressExtractor())
    r.register("typescript/nestjs", NestJsExtractor())
    # Go
    r.register("go/gin", GinExtractor())
    return r
