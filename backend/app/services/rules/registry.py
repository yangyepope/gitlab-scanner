"""RulesRegistry — central query interface across all rule sources.

Mirrors `ExtractorRegistry` (ADR-0015 §2): one place to register sources,
one set of methods to query them. AI engine calls these methods to pull
relevant rule descriptions for prompt construction.

Indexes built on first query, cached after:
  - by_cwe[CWE-NNN] → list[RuleRecord]
  - by_owasp[A03:2021|API01:2023] → list[RuleRecord]
  - by_asvs[v5.0.0-8.1.1] → list[RuleRecord]
  - by_language[java|python|*] → list[RuleRecord]
  - by_source[master_rules|asvs|...] → list[RuleRecord]

Plus `find_relevant_to_category(category_name)` — the main entry point —
which uses a small mapping table (`CATEGORY_TO_QUERIES`) to translate
a HuntCategory name into a series of `by_cwe` / `by_owasp` / `by_asvs`
calls and merge the results.
"""
from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Iterable

from .source import RuleRecord, RuleSource

logger = logging.getLogger(__name__)


# ── Category → query mapping ─────────────────────────────────────────


# For each AI HuntCategory, define which rule queries to use across sources.
# This is the bridge between "AI categories" and "rule taxonomies".
# Keys must match HuntCategory.name; values list explicit queries.
CATEGORY_TO_QUERIES: dict[str, dict[str, list[str]]] = {
    "owasp_api01_bola": {
        "owasp": ["API01:2023"],
        "cwes":  ["CWE-639", "CWE-284", "CWE-285"],
        "asvs_chapters": ["V8"],  # Authorization
    },
    "owasp_api02_broken_authentication": {
        "owasp": ["API02:2023"],
        "cwes":  ["CWE-287", "CWE-294", "CWE-307", "CWE-521", "CWE-384", "CWE-613"],
        "asvs_chapters": ["V6", "V7"],  # Authentication, Session Management
    },
    "owasp_api03_bopla": {
        "owasp": ["API03:2023"],
        "cwes":  ["CWE-915", "CWE-213", "CWE-200"],
        "asvs_chapters": ["V8"],
    },
    "owasp_api04_unrestricted_resource_consumption": {
        "owasp": ["API04:2023"],
        "cwes":  ["CWE-770", "CWE-400", "CWE-307"],
        "asvs_chapters": [],
    },
    "owasp_api05_bfla": {
        "owasp": ["API05:2023"],
        "cwes":  ["CWE-285", "CWE-862", "CWE-863"],
        "asvs_chapters": ["V8"],
    },
    "owasp_api06_sensitive_business_flows": {
        "owasp": ["API06:2023"],
        "cwes":  ["CWE-840", "CWE-841", "CWE-799"],
        "asvs_chapters": ["V2"],  # Validation and Business Logic
    },
    "owasp_api07_ssrf": {
        "owasp": ["API07:2023"],
        "cwes":  ["CWE-918"],
        "asvs_chapters": [],
    },
    "owasp_api08_security_misconfiguration": {
        "owasp": ["API08:2023"],
        "cwes":  ["CWE-16", "CWE-548", "CWE-209", "CWE-942"],
        "asvs_chapters": ["V13"],  # Configuration
    },
    "owasp_api09_improper_inventory": {
        "owasp": ["API09:2023"],
        "cwes":  ["CWE-1059", "CWE-1295"],
        "asvs_chapters": ["V13"],
    },
    "owasp_api10_unsafe_consumption_of_apis": {
        "owasp": ["API10:2023"],
        "cwes":  ["CWE-829", "CWE-345", "CWE-444"],
        "asvs_chapters": ["V4"],  # API and Web Service
    },
    "crypto_misuse": {
        "owasp": [],
        "cwes":  ["CWE-327", "CWE-330", "CWE-347", "CWE-916", "CWE-326"],
        "asvs_chapters": ["V11", "V9"],  # Cryptography, Self-contained Tokens
    },
    "known_fp_drift": {
        "owasp": [],
        "cwes":  ["CWE-1188"],
        "asvs_chapters": [],
    },
}


# ── Registry ─────────────────────────────────────────────────────────


class RulesRegistry:
    """Central registry across all rule sources. See module docstring."""

    def __init__(self) -> None:
        self._sources: dict[str, RuleSource] = {}
        self._all_rules: list[RuleRecord] | None = None   # cached
        self._by_cwe: dict[str, list[RuleRecord]] | None = None
        self._by_owasp: dict[str, list[RuleRecord]] | None = None
        self._by_asvs: dict[str, list[RuleRecord]] | None = None
        self._by_lang: dict[str, list[RuleRecord]] | None = None
        self._by_source: dict[str, list[RuleRecord]] | None = None

    # ── registration ──

    def register(self, source: RuleSource) -> None:
        if source.name in self._sources:
            logger.warning(
                "RulesRegistry: overwriting existing source %r", source.name
            )
        self._sources[source.name] = source
        self._invalidate()

    def unregister(self, name: str) -> None:
        if name in self._sources:
            del self._sources[name]
            self._invalidate()

    def source_names(self) -> list[str]:
        return sorted(self._sources)

    # ── lookups ──

    def all_rules(self) -> list[RuleRecord]:
        if self._all_rules is None:
            self._build_indexes()
        return self._all_rules  # type: ignore[return-value]

    def find_by_cwe(self, cwe: str) -> list[RuleRecord]:
        if self._by_cwe is None:
            self._build_indexes()
        return self._by_cwe.get(cwe, [])  # type: ignore[union-attr]

    def find_by_owasp(self, ref: str) -> list[RuleRecord]:
        if self._by_owasp is None:
            self._build_indexes()
        return self._by_owasp.get(ref, [])  # type: ignore[union-attr]

    def find_by_asvs(self, ref: str) -> list[RuleRecord]:
        """Look up by exact ASVS ref (e.g. 'v5.0.0-8.1.1') OR by chapter
        prefix (e.g. 'V8' returns all of chapter 8)."""
        if self._by_asvs is None:
            self._build_indexes()
        # Exact match first
        exact = self._by_asvs.get(ref, [])  # type: ignore[union-attr]
        if exact:
            return exact
        # Chapter prefix match — e.g. ref="V8" matches all v5.0.0-8.x.y
        normalized = ref.upper().lstrip("V").rstrip(".")
        if not normalized.isdigit():
            return []
        chapter_num = int(normalized)
        out: list[RuleRecord] = []
        for asvs_ref, rules in self._by_asvs.items():  # type: ignore[union-attr]
            if _matches_chapter(asvs_ref, chapter_num):
                out.extend(rules)
        # Dedup
        seen: set[tuple[str, str]] = set()
        result: list[RuleRecord] = []
        for r in out:
            key = (r.source, r.rule_id)
            if key not in seen:
                seen.add(key)
                result.append(r)
        return result

    def find_by_language(self, language: str) -> list[RuleRecord]:
        if self._by_lang is None:
            self._build_indexes()
        return self._by_lang.get(language, [])  # type: ignore[union-attr]

    def find_by_source(self, source: str) -> list[RuleRecord]:
        if self._by_source is None:
            self._build_indexes()
        return self._by_source.get(source, [])  # type: ignore[union-attr]

    def find_relevant_to_category(
        self,
        category_name: str,
        *,
        language: str | None = None,
        max_rules: int = 30,
    ) -> list[RuleRecord]:
        """Return rules relevant to an AI HuntCategory (by name).

        Looks up the owasp_refs / cwes / asvs_chapters for `category_name`
        in `CATEGORY_TO_QUERIES`, then delegates to `find_relevant`. Kept
        for back-compat with code-defined categories that don't carry their
        own mapping; DB-backed categories call `find_relevant` directly.
        """
        spec = CATEGORY_TO_QUERIES.get(category_name)
        if spec is None:
            return []
        return self.find_relevant(
            owasp=spec.get("owasp", []),
            cwes=spec.get("cwes", []),
            asvs_chapters=spec.get("asvs_chapters", []),
            language=language,
            max_rules=max_rules,
        )

    def find_relevant(
        self,
        *,
        owasp: Iterable[str] = (),
        cwes: Iterable[str] = (),
        asvs_chapters: Iterable[str] = (),
        language: str | None = None,
        max_rules: int = 30,
    ) -> list[RuleRecord]:
        """Return rules matching the given owasp/cwe/asvs refs, deduped.

        The explicit-refs form used by DB-backed HuntCategory (whose mapping
        is editable). A rule with `languages=()` is language-agnostic and
        always included; `max_rules` caps prompt-token cost.
        """
        collected: list[RuleRecord] = []
        seen: set[tuple[str, str]] = set()

        def add(rules: Iterable[RuleRecord]) -> None:
            for r in rules:
                key = (r.source, r.rule_id)
                if key in seen:
                    continue
                if language and r.languages and language not in r.languages:
                    continue
                seen.add(key)
                collected.append(r)

        for owasp_ref in owasp:
            add(self.find_by_owasp(owasp_ref))
        for cwe in cwes:
            add(self.find_by_cwe(cwe))
        for chapter in asvs_chapters:
            add(self.find_by_asvs(chapter))

        return collected[:max_rules]

    # ── internals ──

    def _invalidate(self) -> None:
        self._all_rules = None
        self._by_cwe = None
        self._by_owasp = None
        self._by_asvs = None
        self._by_lang = None
        self._by_source = None

    def _build_indexes(self) -> None:
        all_rules: list[RuleRecord] = []
        by_cwe: dict[str, list[RuleRecord]] = defaultdict(list)
        by_owasp: dict[str, list[RuleRecord]] = defaultdict(list)
        by_asvs: dict[str, list[RuleRecord]] = defaultdict(list)
        by_lang: dict[str, list[RuleRecord]] = defaultdict(list)
        by_source: dict[str, list[RuleRecord]] = defaultdict(list)

        for source in self._sources.values():
            try:
                records = source.iter_rules()
            except Exception:
                logger.exception(
                    "RulesRegistry: source %r failed to enumerate — skipping",
                    source.name,
                )
                continue
            for r in records:
                all_rules.append(r)
                by_source[r.source].append(r)
                for cwe in r.cwes:
                    by_cwe[cwe].append(r)
                for owasp in r.owasp_refs:
                    by_owasp[owasp].append(r)
                for asvs in r.asvs_refs:
                    by_asvs[asvs].append(r)
                for lang in r.languages or ("*",):
                    by_lang[lang].append(r)

        self._all_rules = all_rules
        self._by_cwe = dict(by_cwe)
        self._by_owasp = dict(by_owasp)
        self._by_asvs = dict(by_asvs)
        self._by_lang = dict(by_lang)
        self._by_source = dict(by_source)

        logger.info(
            "RulesRegistry: indexed %d rules from %d source(s) — "
            "CWE keys=%d, OWASP keys=%d, ASVS keys=%d, lang keys=%d",
            len(all_rules), len(self._sources),
            len(self._by_cwe), len(self._by_owasp),
            len(self._by_asvs), len(self._by_lang),
        )


def _matches_chapter(asvs_ref: str, chapter_num: int) -> bool:
    """Match e.g. 'v5.0.0-8.1.1' against chapter_num=8."""
    # asvs_ref format: v5.0.0-<chapter>.<section>.<requirement>
    if "-" not in asvs_ref:
        return False
    try:
        rest = asvs_ref.split("-", 1)[1]
        first_dot = rest.split(".", 1)[0]
        return int(first_dot) == chapter_num
    except (ValueError, IndexError):
        return False


# ── Prompt rendering ────────────────────────────────────────────────


def format_rules_block(rules: list[RuleRecord], *, max_chars: int = 8000) -> str:
    """Render rule records into a Markdown block suitable for splicing
    into an AI prompt under "Reference rules".

    Truncates at `max_chars` to keep token cost in check. Rules dropped
    by truncation are noted in a trailing line so the model knows the
    list isn't exhaustive.
    """
    if not rules:
        return ""

    header = (
        "## Reference rules (authoritative)\n\n"
        "The following rules apply to this category. They come from "
        "Semgrep + CodeQL metadata (`master_rules`) and OWASP ASVS "
        "(`asvs`). Use them as authoritative guidance on what to look "
        "for — but apply judgment for the specific code you're auditing.\n\n"
    )
    chunks = [header]
    consumed = len(header)
    dropped = 0

    for r in rules:
        ref_bits: list[str] = []
        if r.cwes:
            ref_bits.append(f"CWE: {', '.join(r.cwes)}")
        if r.owasp_refs:
            ref_bits.append(f"OWASP: {', '.join(r.owasp_refs)}")
        if r.asvs_refs:
            ref_bits.append(f"ASVS: {', '.join(r.asvs_refs)}")
        if r.level:
            ref_bits.append(f"Level: {r.level}")
        refs_line = " · ".join(ref_bits)

        body_lines = [f"### [{r.source}] {r.rule_id}  {r.title}"]
        if refs_line:
            body_lines.append(f"*{refs_line}*")
        if r.description:
            # Keep descriptions tight; one paragraph max
            desc = r.description.replace("\r\n", "\n")
            body_lines.append("")
            body_lines.append(desc[:600])
        body_lines.append("")
        block = "\n".join(body_lines) + "\n"

        if consumed + len(block) > max_chars:
            dropped = len(rules) - rules.index(r)
            break
        chunks.append(block)
        consumed += len(block)

    if dropped:
        chunks.append(
            f"\n_({dropped} more relevant rules omitted to keep prompt size manageable.)_\n"
        )

    return "".join(chunks)
