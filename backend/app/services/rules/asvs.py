"""AsvsSource — adapter for OWASP ASVS v5.0.0 rule library.

Data layout (under `data/rules/asvs/`):

  asvs_v5.json    — machine-readable, 345 requirements
                    {standard, version, release_date, license, source_root,
                     chapters: [{id, number, title, source_url, sections:
                                 [{id, number, title, requirements:
                                   [{id, ref, level, level_name, description,
                                     source_url, anchor}]}]}]}
  chapters/V<NN>-*.md  — human-curated per-chapter doc with structured
                          YAML rule-mapping blocks (one per requirement).
                          Adds: `intent` (AI-formatted), SEC-V id, human
                          category title. Used to enrich RuleRecord.extra.
  INDEX.md / README.md — informational

Mapping to RuleRecord:
  - source       = "asvs"
  - rule_id      = req["ref"]                  → "v5.0.0-8.1.1"
  - title        = first sentence of description
  - description  = YAML `intent` if available (has `[ASVS <ref>]` prefix),
                   else JSON `description`
  - cwes         = []                          — ASVS doesn't tag CWE directly
  - owasp_refs   = []                          — ASVS isn't OWASP Top 10
  - asvs_refs    = (req["ref"],)               → enables registry's by_asvs lookup
  - languages    = ()                          → language-agnostic standard
  - level        = req["level_name"]            → "L1" / "L2" / "L3"
  - license      = "CC BY-SA 4.0"
  - source_url   = req["source_url"]
  - extra        = {sec_id: "SEC-V8-8-1-3", category: "V8 Authorization", ...}
"""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path

from .source import RuleRecord

logger = logging.getLogger(__name__)

_DEFAULT_JSON = Path("data/rules/asvs/asvs_v5.json")
_DEFAULT_CHAPTERS_DIR = Path("data/rules/asvs/chapters")


def _first_sentence(text: str, max_chars: int = 120) -> str:
    """Pull out the first sentence as a title."""
    if not text:
        return ""
    for end in (". ", "。", ".\n"):
        idx = text.find(end)
        if 0 < idx < max_chars:
            return text[:idx + 1].strip()
    return text[:max_chars].strip()


# Each chapter MD has YAML blocks like:
#   ```yaml
#   id: SEC-V8-8-1-3
#   asvs_ref: v5.0.0-8.1.3
#   level: L3
#   category: V8 Authorization
#   intent: |
#     [ASVS v5.0.0-8.1.3] Verify that ...
#   source: ...
#   license: CC BY-SA 4.0
#   ```
_RE_YAML_BLOCK = re.compile(r"```yaml\s*\n(.+?)\n```", re.DOTALL)


def _parse_yaml_block(block: str) -> dict:
    """Minimal YAML parser for the structured rule-mapping blocks.

    We do NOT pull in PyYAML — the blocks have a fixed schema we know,
    and a 30-line parser is cheaper than the dependency.
    """
    out: dict[str, str] = {}
    lines = block.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        if ":" not in line:
            i += 1
            continue
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.strip()
        if value == "|":
            # Block scalar — collect indented continuation lines
            i += 1
            collected: list[str] = []
            while i < len(lines):
                cont = lines[i]
                if cont.startswith("  ") or cont.startswith("\t"):
                    collected.append(cont.lstrip())
                    i += 1
                elif not cont.strip():
                    # blank line: end of scalar
                    i += 1
                    break
                else:
                    break
            out[key] = "\n".join(collected).strip()
        else:
            out[key] = value
            i += 1
    return out


def _load_chapter_metadata(chapters_dir: Path) -> dict[str, dict]:
    """Walk chapters/*.md, extract one dict per asvs_ref from YAML blocks.

    Returns a dict keyed by ASVS ref like "v5.0.0-8.1.3" with values
    containing `intent`, `sec_id`, `category` (if present).

    Failure mode: missing or malformed chapter files just produce an
    empty result — JSON remains authoritative.
    """
    if not chapters_dir.is_dir():
        return {}

    meta: dict[str, dict] = {}
    for md_file in sorted(chapters_dir.glob("V*.md")):
        try:
            text = md_file.read_text(encoding="utf-8")
        except OSError as exc:
            logger.warning("AsvsSource: read failed %s: %s", md_file, exc)
            continue
        for m in _RE_YAML_BLOCK.finditer(text):
            block = m.group(1)
            parsed = _parse_yaml_block(block)
            asvs_ref = parsed.get("asvs_ref")
            if not asvs_ref:
                continue
            meta[asvs_ref] = {
                "intent":   parsed.get("intent", ""),
                "sec_id":   parsed.get("id", ""),
                "category": parsed.get("category", ""),
                "source_md_file": md_file.name,
            }
    return meta


class AsvsSource:
    """Adapts data/rules/asvs/ (JSON + chapter markdown) to RuleRecord.

    JSON is the authoritative structural source (345 requirements).
    Chapter MD adds curated `intent` text + SEC-V id + human category.
    Both files are owned by the same upstream (OWASP ASVS v5.0.0); the
    chapter MD is a project-internal enrichment built from the same
    source.
    """

    name = "asvs"

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        chapters_dir: Path | str | None = None,
    ) -> None:
        self._path = Path(path) if path is not None else _DEFAULT_JSON
        self._chapters_dir = (
            Path(chapters_dir) if chapters_dir is not None
            else _DEFAULT_CHAPTERS_DIR
        )
        self._records: list[RuleRecord] | None = None

    def iter_rules(self) -> list[RuleRecord]:
        if self._records is not None:
            return self._records
        if not self._path.is_file():
            logger.warning(
                "AsvsSource: file not found at %s — registering empty source",
                self._path,
            )
            self._records = []
            return self._records

        try:
            payload = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.error("AsvsSource: failed to load %s: %s", self._path, exc)
            self._records = []
            return self._records

        # Load chapter MD enrichment data
        chapter_meta = _load_chapter_metadata(self._chapters_dir)
        if chapter_meta:
            logger.info(
                "AsvsSource: enriched with %d chapter-MD entries from %s",
                len(chapter_meta), self._chapters_dir,
            )

        std_license = payload.get("license") or "CC BY-SA 4.0"
        version = payload.get("version") or "5.0.0"

        records: list[RuleRecord] = []
        for chapter in payload.get("chapters") or []:
            chapter_num = chapter.get("number")
            chapter_title = chapter.get("title") or ""
            for section in chapter.get("sections") or []:
                section_title = section.get("title") or ""
                for req in section.get("requirements") or []:
                    ref = req.get("ref")
                    json_desc = (req.get("description") or "").strip()
                    if not isinstance(ref, str) or not json_desc:
                        continue
                    level_name = req.get("level_name")

                    # Prefer MD-curated `intent` over JSON `description`
                    # (intent has [ASVS <ref>] prefix → better for AI prompts)
                    md_meta = chapter_meta.get(ref, {})
                    description = md_meta.get("intent") or json_desc

                    records.append(RuleRecord(
                        source=self.name,
                        rule_id=ref,
                        title=_first_sentence(json_desc),
                        description=description,
                        cwes=(),
                        owasp_refs=(),
                        asvs_refs=(ref,),
                        languages=(),
                        severity=None,
                        level=level_name if isinstance(level_name, str) else None,
                        license=std_license,
                        source_url=req.get("source_url") or req.get("anchor"),
                        extra={
                            "version":         version,
                            "chapter":         f"V{chapter_num}" if chapter_num else "",
                            "chapter_title":   chapter_title,
                            "section":         section.get("number"),
                            "section_title":   section_title,
                            "level":           req.get("level"),
                            # From chapter MD (may be empty if MD missing)
                            "sec_id":          md_meta.get("sec_id", ""),
                            "category_label":  md_meta.get("category", ""),
                            "source_md_file":  md_meta.get("source_md_file", ""),
                        },
                    ))

        logger.info(
            "AsvsSource: loaded %d requirements (ASVS v%s) from %s",
            len(records), version, self._path,
        )
        self._records = records
        return self._records
