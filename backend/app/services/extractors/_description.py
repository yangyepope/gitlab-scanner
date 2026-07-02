"""Shared helpers for extracting business descriptions from Java source.

Two sources of business description are recognized, in priority order:

1. `@Operation(summary = "...", description = "...")` — Swagger v3 (OpenAPI).
   `summary` and `description` are joined with " — " if both present.

2. Javadoc `/** ... */` immediately preceding the annotation block.
   Leading `*` and surrounding whitespace are stripped; consecutive
   non-empty lines are joined with " ".

When neither is present, returns None.

These helpers operate on Java source as plain text and don't depend on the
rest of the extractor's machinery, so they can be unit-tested in isolation
and reused by both the Spring (inbound) and Feign (outbound) extractors.
"""
from __future__ import annotations

import re

# Walks back to find a Javadoc block immediately above a position in the source.
# We search the segment of text *preceding* the annotation line.
_RE_OPERATION = re.compile(
    r"@Operation\s*\(([^)]*)\)", re.DOTALL
)
_RE_OPERATION_FIELD = re.compile(
    r'\b(summary|description)\s*=\s*"((?:[^"\\]|\\.)*)"'
)


def extract_description(text: str, annotation_pos: int) -> str | None:
    """Extract a business description for the annotation at `annotation_pos`.

    Looks for @Operation in the small window between the preceding method/class
    boundary and `annotation_pos`. If absent, falls back to the most recent
    Javadoc block in the same window.
    """
    # Find the window: from the last `}` or `;` before annotation_pos
    # (i.e., the end of the previous declaration), or the start of the file.
    window_start = max(
        text.rfind("}", 0, annotation_pos),
        text.rfind(";", 0, annotation_pos),
    )
    if window_start == -1:
        window_start = 0
    window = text[window_start:annotation_pos]

    op_summary = _extract_operation(window)
    if op_summary:
        return op_summary

    return _extract_javadoc(window)


def _extract_operation(window: str) -> str | None:
    """Find @Operation in the window and assemble its summary/description."""
    m = _RE_OPERATION.search(window)
    if not m:
        return None
    args = m.group(1)
    fields: dict[str, str] = {}
    for fm in _RE_OPERATION_FIELD.finditer(args):
        key = fm.group(1)
        # Decode common escape sequences
        value = fm.group(2).replace('\\"', '"').replace("\\\\", "\\").strip()
        if value:
            fields[key] = value
    summary = fields.get("summary")
    description = fields.get("description")
    if summary and description and description != summary:
        return f"{summary} — {description}"
    return summary or description


def _extract_javadoc(window: str) -> str | None:
    """Find the LAST `/** ... */` block in window and clean it up."""
    start = window.rfind("/**")
    if start == -1:
        return None
    end = window.find("*/", start)
    if end == -1:
        return None
    raw = window[start + 3 : end]
    return _clean_javadoc(raw)


def _clean_javadoc(raw: str) -> str | None:
    """Strip leading `*` and surrounding whitespace; drop tag lines (@param/@return)."""
    lines: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("*"):
            stripped = stripped[1:].strip()
        # Skip Javadoc tags — they're noise for business description.
        if stripped.startswith("@"):
            continue
        if stripped:
            lines.append(stripped)
    if not lines:
        return None
    joined = " ".join(lines)
    # Collapse runs of whitespace.
    return re.sub(r"\s+", " ", joined).strip() or None
