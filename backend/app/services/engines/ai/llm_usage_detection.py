"""Detect whether the codebase being scanned uses an LLM API.

When LLM usage is detected, scan.py extends the AI engine's category
list with OWASP_LLM_TOP10 — the 10 LLM-specific audit lenses we don't
need to apply to projects that don't call LLMs.

Detection is conservative on the false-positive side: matching any one
of the patterns flips the switch. The cost of a false positive is just
10 extra AI categories per interface (a slower scan, no wrong findings).

What we DON'T do:
  - We don't classify which LLM provider — Anthropic/OpenAI/local — that's
    LLM03's job to detect inside the audit.
  - We don't gate on file count / pattern count — one well-placed call is
    enough to warrant the LLM Top 10 lens.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)


# Patterns that strongly suggest LLM API usage. Each is matched as a
# substring within the first ~10KB of each file we inspect.
_PATTERNS = (
    # Anthropic
    "import anthropic", "from anthropic", "anthropic.Anthropic",
    "messages.create", "@anthropic-ai/sdk", "claude.messages",
    "ANTHROPIC_API_KEY", "/v1/messages",
    # OpenAI
    "import openai", "from openai", "openai.ChatCompletion",
    "openai.OpenAI(", "OPENAI_API_KEY", "/v1/chat/completions",
    "embeddings.create",
    # LangChain / LlamaIndex / others
    "from langchain", "import langchain", "LLMChain",
    "ChatPromptTemplate", "from llama_index",
    # Vector stores commonly paired with LLM use
    "VectorStore", "from chromadb", "import chromadb",
    "from pinecone", "import pinecone",
    "FAISS.from_documents",
    # Generic
    "ChatCompletion.create",
)

# Filesystem locations we'll never scan (too expensive, no signal).
_SKIP_DIRS = {
    ".git", "node_modules", "target", "build", "dist", "vendor",
    ".gradle", ".idea", "__pycache__", "venv", ".venv",
}

_SOURCE_EXTS = {".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".kt", ".go"}

# Cap on bytes we'll read per file. Anything past this is almost never
# the place where someone first imports openai.
_FILE_READ_LIMIT = 10_240

# Cap on number of files we'll inspect. Big monorepos otherwise dominate
# the dependency-analysis prelude.
_MAX_FILES_TO_SCAN = 5_000


def detect_llm_usage(code_root: Path) -> bool:
    """Walk `code_root` looking for LLM-API signature patterns.

    Returns True at the first match. Returns False after scanning up
    to `_MAX_FILES_TO_SCAN` files without a hit, or if the root is
    empty / unreadable.
    """
    if not code_root.is_dir():
        return False

    seen = 0
    for dirpath, dirnames, filenames in os.walk(code_root):
        # Prune skip dirs in place so os.walk doesn't recurse into them.
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for filename in filenames:
            ext = os.path.splitext(filename)[1].lower()
            if ext not in _SOURCE_EXTS:
                continue
            seen += 1
            if seen > _MAX_FILES_TO_SCAN:
                logger.debug(
                    "detect_llm_usage: hit file cap %d without match",
                    _MAX_FILES_TO_SCAN,
                )
                return False
            path = Path(dirpath) / filename
            try:
                with path.open("rb") as fh:
                    head = fh.read(_FILE_READ_LIMIT)
            except OSError:
                continue
            # Treat as text — fail-soft on encoding.
            try:
                text = head.decode("utf-8", errors="replace")
            except UnicodeError:
                continue
            for pat in _PATTERNS:
                if pat in text:
                    logger.info(
                        "detect_llm_usage: matched pattern %r in %s",
                        pat, path.relative_to(code_root),
                    )
                    return True
    return False
