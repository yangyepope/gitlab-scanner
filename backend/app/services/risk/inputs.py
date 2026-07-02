"""Inputs for the interface risk classifier.

A plain dataclass keeps the classifier free of ORM/DB coupling, so it can
be unit-tested with a hand-built input and a stub AIClient — mirroring how
`knowledge/classifier.py` takes an `MdCandidate`.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class InterfaceRiskInput:
    """Everything the classifier needs to risk-rate one endpoint."""

    interface_id: int
    http_method: str
    path: str
    handler: str | None
    description: str | None
    # Source code of the handler (+ reachable methods), already sliced and
    # truncated by the caller via engines/ai/scope.build_scope().
    handler_code_excerpt: str
    # A trimmed slice of the service business context (CLAUDE.md / knowledge
    # docs). Same string reused across all interfaces of a service to
    # maximize Claude prompt-cache hits.
    business_context_excerpt: str
