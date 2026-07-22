"""Rules registry — see ADR-0015 §10 and `registry.py` for full design.

Public API:
  - RuleRecord, RuleSource   — the data shape + plugin contract
  - RulesRegistry            — central index across sources
  - MasterRulesSource        — data/master_rules.json adapter
  - AsvsSource               — data/rules/asvs/ adapter
  - CATEGORY_TO_QUERIES      — HuntCategory → query mapping
  - build_default_registry() — production registry with all sources wired
"""
from .asvs import AsvsSource
from .custom_store import DbRuleSource, refresh_custom_rules
from .master_rules import MasterRulesSource
from .registry import CATEGORY_TO_QUERIES, RulesRegistry, format_rules_block
from .source import RuleRecord, RuleSource


def build_default_registry() -> RulesRegistry:
    """Production registry with all built-in sources registered.

    Sources are added in priority order; sources that fail to load file
    silently produce empty record lists and the registry continues. The
    custom source (FEAT-021) reads an in-memory snapshot refreshed from the
    DB on startup + after each write — empty snapshot = no custom rules.
    """
    r = RulesRegistry()
    r.register(MasterRulesSource())
    r.register(AsvsSource())
    r.register(DbRuleSource())
    return r


__all__ = [
    "AsvsSource",
    "CATEGORY_TO_QUERIES",
    "DbRuleSource",
    "MasterRulesSource",
    "RuleRecord",
    "RuleSource",
    "RulesRegistry",
    "build_default_registry",
    "format_rules_block",
    "refresh_custom_rules",
]
