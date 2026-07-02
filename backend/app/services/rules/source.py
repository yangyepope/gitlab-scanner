"""Unified rule record — source-agnostic representation.

Every rule source (master_rules.json, ASVS, CWE table, OWASP Top 10,
future PCI-DSS / GDPR / company internal baseline …) produces records in
THIS shape. The AI engine consumes RuleRecords without caring about
which source produced them.

See the `rules` package docstring for design rationale and ADR-0015 §10.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class RuleRecord:
    """One rule from any source — unified canonical shape.

    Required fields:
      source       — adapter name (e.g. "master_rules" / "asvs" / "cwe_table")
      rule_id      — source-native ID (RULE-1446 / v5.0.0-8.1.1 / CWE-89 / ...)
      title        — short label
      description  — natural-language explanation (main field AI consumes)
      license      — license under which the rule text is distributed

    Optional fields:
      cwes / owasp_refs / asvs_refs / languages / severity / level
      source_url   — canonical URL to the rule's authoritative document
    """

    source: str
    rule_id: str
    title: str
    description: str
    license: str = ""
    cwes: tuple[str, ...] = ()
    owasp_refs: tuple[str, ...] = ()     # "A03:2021" / "API01:2023" / ...
    asvs_refs: tuple[str, ...] = ()      # "v5.0.0-8.1.1" / ...
    languages: tuple[str, ...] = ()      # "java" / "python" / "*" (any)
    severity: str | None = None
    level: str | None = None             # ASVS L1/L2/L3 etc
    source_url: str | None = None
    extra: dict = field(default_factory=dict, hash=False, compare=False)


class RuleSource(Protocol):
    """Adapter contract — any rule library plugs in by implementing this.

    Implementations must be **deterministic and cheap**: `iter_rules()`
    is called at registry-load time and the result is cached. Don't put
    network calls or LLM calls behind this — sources are static knowledge.
    """

    name: str   # source identifier, e.g. "master_rules" / "asvs"

    def iter_rules(self) -> list[RuleRecord]:
        """Return all rules this source contains."""
        ...
