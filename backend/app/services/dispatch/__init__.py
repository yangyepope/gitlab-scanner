"""Language detection + extractor dispatch — see ADR-0015 §2.

Two pieces:
  - LanguageDetector: identify what languages a service is in
  - ExtractorRegistry: map (lang, framework) → Extractor, dispatch

This package is intentionally separate from app.services.extractors so
the registry doesn't pull in every extractor at import time (and so
adding new languages doesn't require touching the extractors package's
existing files).
"""
from .detector import DetectionResult, LanguageStats, detect_languages
from .registry import ExtractorRegistry, build_default_registry

__all__ = [
    "DetectionResult",
    "ExtractorRegistry",
    "LanguageStats",
    "build_default_registry",
    "detect_languages",
]
