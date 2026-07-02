"""MasterRulesSource — adapter for `data/master_rules.json`.

The file is the merged metadata of Semgrep + CodeQL rules (2,038 entries)
produced offline by the scripts in the data/ directory. Each entry has:

  id              — RULE-NNNN
  name            — short label
  primary_cwe     — "CWE-NNN" or "(none)"
  all_cwes        — list of CWE-NNN
  owasp_top10_2021 — "A03" | list | None
  primary_language — "java" | "python" | ...
  languages       — list (may be missing in some rows)
  severity        — string or None
  descriptions    — list of {"tool": "Semgrep|CodeQL", "text": "..."}
  primary_sources — list of {"tool", "id", "source_path"}

Mapping to `RuleRecord`:
  - source = "master_rules"
  - rule_id = entry["id"]
  - title = entry["name"]
  - description = entry["descriptions"][0]["text"] (joined if multi-tool)
  - cwes = [primary_cwe] + all_cwes (deduped, filter "(none)")
  - owasp_refs = ["A03:2021"] from owasp_top10_2021 field
  - languages = [primary_language] (or all languages if available)
  - license = "" (rules come from Semgrep/CodeQL upstream — varies)
"""
from __future__ import annotations

import json
import logging
from functools import lru_cache
from pathlib import Path

from app.core.config import settings

from .source import RuleRecord

logger = logging.getLogger(__name__)


def _resolve_path(path: Path | str | None) -> Path:
    if path is not None:
        return Path(path)
    # Default: relative to backend/ (where pyproject.toml lives).
    # All rule data is unified under data/rules/ — see ADR-0015 §10.
    return Path("data/rules/master_rules.json")


def _normalize_owasp(value) -> tuple[str, ...]:
    """Normalize owasp_top10_2021 field to canonical refs like 'A03:2021'."""
    if value is None:
        return ()
    raw = value if isinstance(value, list) else [value]
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            continue
        s = item.strip().upper()
        if not s:
            continue
        # Common formats: "A03" / "A03:2021" / "A3"
        if s.startswith("A") and ":" not in s:
            # Add :2021 suffix
            num = s.lstrip("A")
            try:
                int(num)
                s = f"A{num.zfill(2)}:2021"
            except ValueError:
                pass
        out.append(s)
    return tuple(out)


def _normalize_cwes(primary: str | None, all_cwes) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()
    candidates: list[str] = []
    if primary:
        candidates.append(primary)
    if isinstance(all_cwes, list):
        candidates.extend(c for c in all_cwes if isinstance(c, str))
    for c in candidates:
        s = c.strip().upper()
        if not s or s in ("(NONE)", "NONE"):
            continue
        if s in seen:
            continue
        seen.add(s)
        out.append(s)
    return tuple(out)


def _join_descriptions(descs) -> str:
    if not isinstance(descs, list):
        return ""
    parts: list[str] = []
    for d in descs:
        if not isinstance(d, dict):
            continue
        text = d.get("text")
        if isinstance(text, str) and text.strip():
            tool = d.get("tool") or "?"
            parts.append(f"[{tool}] {text.strip()}")
    return "\n\n".join(parts)


def _normalize_languages(entry: dict) -> tuple[str, ...]:
    langs = entry.get("languages")
    if isinstance(langs, list):
        return tuple(l.lower() for l in langs if isinstance(l, str))
    primary = entry.get("primary_language")
    if isinstance(primary, str) and primary:
        return (primary.lower(),)
    return ()


class MasterRulesSource:
    """Adapts data/master_rules.json to RuleRecord."""

    name = "master_rules"

    def __init__(self, path: Path | str | None = None) -> None:
        self._path = _resolve_path(path)
        self._records: list[RuleRecord] | None = None

    def iter_rules(self) -> list[RuleRecord]:
        if self._records is not None:
            return self._records
        if not self._path.is_file():
            logger.warning(
                "MasterRulesSource: file not found at %s — "
                "registering empty source", self._path,
            )
            self._records = []
            return self._records

        try:
            payload = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.error(
                "MasterRulesSource: failed to load %s: %s", self._path, exc
            )
            self._records = []
            return self._records

        rules = payload.get("rules") or []
        records: list[RuleRecord] = []
        for entry in rules:
            if not isinstance(entry, dict):
                continue
            rule_id = entry.get("id")
            name = entry.get("name") or ""
            if not isinstance(rule_id, str) or not rule_id:
                continue

            records.append(RuleRecord(
                source=self.name,
                rule_id=rule_id,
                title=name,
                description=_join_descriptions(entry.get("descriptions")),
                cwes=_normalize_cwes(
                    entry.get("primary_cwe"), entry.get("all_cwes"),
                ),
                owasp_refs=_normalize_owasp(entry.get("owasp_top10_2021")),
                asvs_refs=(),
                languages=_normalize_languages(entry),
                severity=entry.get("severity"),
                level=None,
                license="",
                source_url=None,
                extra={"primary_sources": entry.get("primary_sources") or []},
            ))

        logger.info(
            "MasterRulesSource: loaded %d rules from %s",
            len(records), self._path,
        )
        self._records = records
        return self._records
