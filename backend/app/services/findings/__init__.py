"""Findings ingestion + verdicts + lifecycle.

See docs/adr/0013-findings-schema.md.

Modules:
  - writer: compute_dedup_key, upsert_finding, add_verdict,
            close_finding, reopen_finding
  - attribution: L2 containment heuristic for mapping
                 finding (file, line) → interface_id (ADR-0005)
"""
from .attribution import (
    InterfaceIndex,
    attribute,
    attribute_all,
    build_interface_index,
)
from .corroboration import CorroborationReport, corroborate
from .writer import (
    CloseReasonLiteral,
    ConfidenceLiteral,
    FindingInput,
    LayerLiteral,
    ScanVerdictInput,
    UpsertOutcome,
    VerdictLiteral,
    ViaLiteral,
    add_verdict,
    close_finding,
    compute_dedup_key,
    findings_for_interface,
    interfaces_for_finding,
    link_finding_to_interface,
    reopen_finding,
    unlink_finding_from_interface,
    upsert_finding,
)
# Imported LAST: review.py pulls in the engines package, which imports back
# into this package (semgrep → FindingInput). Deferring it until the writer
# names above are bound breaks that init-time cycle.
from .review import FindingReviewer, ReviewReport

__all__ = [
    "CloseReasonLiteral",
    "ConfidenceLiteral",
    "CorroborationReport",
    "FindingInput",
    "FindingReviewer",
    "InterfaceIndex",
    "LayerLiteral",
    "ReviewReport",
    "ScanVerdictInput",
    "UpsertOutcome",
    "VerdictLiteral",
    "ViaLiteral",
    "add_verdict",
    "attribute",
    "attribute_all",
    "build_interface_index",
    "close_finding",
    "compute_dedup_key",
    "corroborate",
    "findings_for_interface",
    "interfaces_for_finding",
    "link_finding_to_interface",
    "reopen_finding",
    "unlink_finding_from_interface",
    "upsert_finding",
]
