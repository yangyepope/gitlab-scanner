"""Project knowledge ingestion.

See docs/adr/0011-business-knowledge-via-claude-md.md for design.

Modules:
  - discovery:  walks a service root and finds CLAUDE.md / docs/ai/*.md
                plus other .md candidates for AI classification
  - classifier: AI-backed (with rule-based prefilter) classification of
                non-convention md files (KB-5)
  - writer:     DB upsert with content-hash + prompt-version caching
  - ingestor:   end-to-end orchestrator (discovery + classifier + writer)
  - context:    build_ai_context() — assemble the AI prompt-context blob
                (KB-6)
"""
from .classifier import (
    ALLOWED_CATEGORIES,
    PROMPT_VERSION,
    AIClientClassifier,
    AnthropicClassifier,
    Category,
    ClassificationResult,
    Classifier,
    CompositeClassifier,
    RuleBasedPrefilter,
    classify_candidates,
)
from .context import (
    DEFAULT_CHAR_BUDGET,
    RELATED_SERVICE_CHAR_BUDGET,
    ContextBudget,
    build_ai_context,
)
from .discovery import (
    DiscoveredDoc,
    DiscoveryResult,
    KnowledgeDocDiscoverer,
    MdCandidate,
)
from .ingestor import IngestionReport, KnowledgeIngestor
from .writer import UpsertReport, upsert_docs

__all__ = [
    "AIClientClassifier",
    "ALLOWED_CATEGORIES",
    "AnthropicClassifier",
    "Category",
    "ClassificationResult",
    "Classifier",
    "CompositeClassifier",
    "ContextBudget",
    "DEFAULT_CHAR_BUDGET",
    "DiscoveredDoc",
    "DiscoveryResult",
    "IngestionReport",
    "KnowledgeDocDiscoverer",
    "KnowledgeIngestor",
    "MdCandidate",
    "PROMPT_VERSION",
    "RELATED_SERVICE_CHAR_BUDGET",
    "RuleBasedPrefilter",
    "UpsertReport",
    "build_ai_context",
    "classify_candidates",
    "upsert_docs",
]
