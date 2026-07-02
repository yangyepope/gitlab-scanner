"""AgentSkills selection — choose relevant SKILL.md docs to inject into
AI prompts. See ADR-0014 §3.2.

A `SkillLoader` is the abstraction that maps (category, file context,
CWE list) → a short list of `SkillRef` to splice into the user prompt's
"methodology" section.

Phase 1 ships:
  - `SkillRef` — lightweight reference (id, name, summary, body)
  - `SkillLoader` Protocol — production implementations plug in here
  - `RuleBasedSkillLoader` — selects skills by category + CWE matching;
                              **does not actually load any skills yet** —
                              just demonstrates the interface and provides
                              a no-op default so AIEngine can keep working
                              without an actual skill library on disk.
  - `StaticSkillLoader` — for tests: hand-built list of skills indexed
                          by (category, cwe) and returns the same data
                          deterministically.

We DON'T ship integration with the 754-skill repo yet — that's runtime
work (clone / package / cache). The Protocol is the architectural lock.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Protocol

from .categories import HuntCategory

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SkillRef:
    """A skill that AIEngine may inject into a prompt.

    `body` is the methodology text spliced into the user prompt.
    `summary` is a short one-liner for logging/auditing.

    The richer metadata fields come from mukul975/Anthropic-Cybersecurity-Skills
    YAML frontmatter (vendored under backend/data/skills/). They drive the
    weighted-overlap scoring in DiskSkillLoader.select().

    Backward compatibility: `cwes`/`domains` retained so legacy code that
    constructed SkillRef without the new fields keeps working.
    """

    skill_id: str               # e.g. "conducting-api-security-testing"
    name: str                   # frontmatter `name` (often same as skill_id)
    summary: str                # one-line description for ops/logging
    body: str = ""              # full methodology markdown (post-frontmatter)

    # Mukul975 schema
    subdomain: str = ""                          # "api-security", "cryptography", etc.
    tags: tuple[str, ...] = ()                   # free-form keywords
    mitre_attack: tuple[str, ...] = ()           # T-IDs like "T1556"
    nist_csf: tuple[str, ...] = ()               # subcategories like "PR.AC-01"
    d3fend_techniques: tuple[str, ...] = ()      # D3F:* IDs (only ~18% of skills)
    atlas_techniques: tuple[str, ...] = ()       # AML.* IDs for LLM-relevant skills

    # Legacy fields — retained for the old StaticSkillLoader test path
    cwes: tuple[str, ...] = ()
    domains: tuple[str, ...] = ()


class SkillLoader(Protocol):
    """Selects relevant SkillRef for a given category + file + CWE triple.

    Implementations must NEVER raise — return [] on any failure to load.
    The AIEngine treats an empty list as "no methodology to inject" and
    continues with the bare category prompt.
    """

    async def select(
        self,
        *,
        category: HuntCategory,
        file_path: str | None = None,
        cwes: Iterable[str] = (),
        max_skills: int = 3,
    ) -> list[SkillRef]: ...


# ── Per-category default domain mapping ──────────────────────────────


# Maps each HuntCategory.name → the AgentSkills "domain" tags it most
# overlaps with. From the ~26 domains in mukul975/Anthropic-Cybersecurity-Skills,
# we use only the ones relevant to white-box SAST (no DFIR / SOC / OT).
CATEGORY_DOMAINS: dict[str, tuple[str, ...]] = {
    # OWASP API Security Top 10 (2023)
    "owasp_api01_bola":                                ("API Security", "Web Application Security",
                                                        "Identity & Access Management"),
    "owasp_api02_broken_authentication":               ("API Security", "Identity & Access Management",
                                                        "Web Application Security"),
    "owasp_api03_bopla":                               ("API Security", "Web Application Security"),
    "owasp_api04_unrestricted_resource_consumption":   ("API Security",),
    "owasp_api05_bfla":                                ("API Security", "Web Application Security",
                                                        "Identity & Access Management"),
    "owasp_api06_sensitive_business_flows":            ("API Security", "Web Application Security",
                                                        "Penetration Testing"),
    "owasp_api07_ssrf":                                ("API Security", "Web Application Security"),
    "owasp_api08_security_misconfiguration":           ("API Security", "Web Application Security",
                                                        "DevSecOps"),
    "owasp_api09_improper_inventory":                  ("API Security", "DevSecOps"),
    "owasp_api10_unsafe_consumption_of_apis":          ("API Security", "Web Application Security"),
    # Retained categories
    "crypto_misuse":                                   ("Cryptography",),
    "known_fp_drift":                                  (),  # project-specific, no domain match
}


# ── No-op loader (default) ───────────────────────────────────────────


class NullSkillLoader:
    """Returns [] for everything. AIEngine uses this when no skill
    library is configured — keeps the engine functional without skills.
    """

    async def select(
        self,
        *,
        category: HuntCategory,
        file_path: str | None = None,
        cwes: Iterable[str] = (),
        max_skills: int = 3,
    ) -> list[SkillRef]:
        return []


# ── Static loader (tests / dev) ──────────────────────────────────────


@dataclass
class StaticSkillLoader:
    """Test-friendly loader backed by an in-memory list of SkillRef.

    Selection algorithm (Phase 1, rule-based — see ADR-0014 §3.2):
      1. Filter to skills whose `domains` intersect the category's
         `CATEGORY_DOMAINS` entry.
      2. Within that filter, rank by overlap with the caller's `cwes`.
      3. Return top `max_skills`.

    No fuzzy matching / embeddings — pure set-overlap arithmetic.
    """

    skills: list[SkillRef] = field(default_factory=list)

    async def select(
        self,
        *,
        category: HuntCategory,
        file_path: str | None = None,
        cwes: Iterable[str] = (),
        max_skills: int = 3,
    ) -> list[SkillRef]:
        category_domains = set(CATEGORY_DOMAINS.get(category.name, ()))
        if not category_domains:
            # Category has no skill-domain mapping (e.g. known_fp_drift —
            # project-specific, no generic methodology applies).
            return []
        cwes_set = set(cwes)

        # Filter by domain overlap
        candidates = [
            s for s in self.skills
            if set(s.domains) & category_domains
        ]

        # Rank by CWE overlap (desc), then skill_id (asc) for determinism
        def rank_key(s: SkillRef) -> tuple[int, str]:
            overlap = len(set(s.cwes) & cwes_set)
            return (-overlap, s.skill_id)

        candidates.sort(key=rank_key)
        return candidates[:max_skills]


# ── Methodology splicing ─────────────────────────────────────────────


def format_methodology_block(skills: list[SkillRef]) -> str:
    """Render a list of SkillRef into a "methodology" section to inject
    into the AI user prompt. Empty list → empty string (caller can skip
    splicing).

    Format is deliberately minimal — bullet of skill_id + name + summary,
    then the body if present. This keeps token cost down while giving
    the model the most actionable info first.
    """
    if not skills:
        return ""
    lines = ["## Methodology guidance (from AgentSkills)", ""]
    for s in skills:
        lines.append(f"### {s.skill_id} — {s.name}")
        if s.summary:
            lines.append(f"_{s.summary}_")
        if s.body:
            lines.append("")
            lines.append(s.body)
        lines.append("")
    return "\n".join(lines)


# ── Disk-backed loader (production) ──────────────────────────────────


# Mapping from our OWASP API category name → mukul975 subdomain(s).
# A category can be served by skills from multiple subdomains (e.g.
# api01_bola benefits from both api-security and identity-access-management
# methodologies).
_CATEGORY_TO_SUBDOMAINS: dict[str, frozenset[str]] = {
    # OWASP API Security Top 10 (2023)
    "owasp_api01_bola": frozenset({
        "api-security", "identity-access-management",
        "web-application-security",
    }),
    "owasp_api02_broken_authentication": frozenset({
        "api-security", "identity-access-management",
        "web-application-security",
    }),
    "owasp_api03_bopla": frozenset({
        "api-security", "web-application-security",
    }),
    "owasp_api04_unrestricted_resource_consumption": frozenset({
        "api-security", "web-application-security",
    }),
    "owasp_api05_bfla": frozenset({
        "api-security", "identity-access-management",
        "web-application-security",
    }),
    "owasp_api06_sensitive_business_flows": frozenset({
        "api-security", "web-application-security",
        "penetration-testing",
    }),
    "owasp_api07_ssrf": frozenset({
        "api-security", "web-application-security",
    }),
    "owasp_api08_security_misconfiguration": frozenset({
        "api-security", "web-application-security",
        "devsecops",
    }),
    "owasp_api09_improper_inventory": frozenset({
        "api-security", "devsecops",
    }),
    "owasp_api10_unsafe_consumption_of_apis": frozenset({
        "api-security", "web-application-security",
    }),
    # Retained categories
    "crypto_misuse": frozenset({"cryptography"}),
    "known_fp_drift": frozenset(),   # project-specific, no generic skill
}


@dataclass
class DiskSkillLoader:
    """Loads SkillRef instances from a directory of vendored skills.

    Each skill lives at `<root>/<skill_id>/SKILL.md` with YAML
    frontmatter (mukul975 schema — see backend/data/skills/manifest.json
    for the upstream provenance).

    Loading is eager:on init, glob all SKILL.md files and parse them
    once. Selection (per-category) then operates on the in-memory
    list and is fast.

    Selection algorithm (no max-skills cap, per task #166 design):
      Score each skill against the requested HuntCategory:
        + 10 per subdomain match (subdomain ∈ category.skill_subdomains)
        +  8 per MITRE ATT&CK technique overlap
        +  4 per NIST CSF subcategory overlap
        +  4 per MITRE D3FEND technique overlap
        +  2 per tag keyword match
      Return ALL skills with score > 0, sorted by score desc, then
      skill_id asc (deterministic ordering for prompt cache stability).

    The caller is responsible for token-budget trimming when the
    methodology block grows too large for the model's context.
    """

    skills: list[SkillRef]

    @classmethod
    def from_directory(cls, root: Path | str) -> "DiskSkillLoader":
        """Eagerly load every SKILL.md under `root`. Skip silently
        if root doesn't exist (degrades to empty loader)."""
        root_path = Path(root)
        loaded: list[SkillRef] = []
        if not root_path.is_dir():
            logger.warning(
                "DiskSkillLoader: directory %s missing — no skills loaded",
                root_path,
            )
            return cls(skills=loaded)
        for skill_md in sorted(root_path.glob("*/SKILL.md")):
            ref = _load_skill_file(skill_md)
            if ref is not None:
                loaded.append(ref)
        logger.info(
            "DiskSkillLoader: loaded %d skills from %s", len(loaded), root_path,
        )
        return cls(skills=loaded)

    async def select(
        self,
        *,
        category: HuntCategory,
        file_path: str | None = None,
        cwes: Iterable[str] = (),
        max_skills: int = 0,    # 0 = no cap (NEW default per #162)
    ) -> list[SkillRef]:
        """See class docstring for the scoring formula. `max_skills=0`
        returns every positively-scored skill; positive values cap."""
        # Pull category metadata if present (new fields land in #162 Phase C).
        cat_subdomains = _category_subdomains(category)
        cat_mitre = frozenset(_getattr_seq(category, "mitre_attack_techniques"))
        cat_nist = frozenset(_getattr_seq(category, "nist_csf_subcategories"))
        cat_d3fend = frozenset(_getattr_seq(category, "d3fend_techniques"))
        cat_keywords = frozenset(
            k.lower() for k in _getattr_seq(category, "skill_keywords")
        )

        scored: list[tuple[int, SkillRef]] = []
        for skill in self.skills:
            score = 0
            if skill.subdomain in cat_subdomains:
                score += 10
            score += 8 * len(set(skill.mitre_attack) & cat_mitre)
            score += 4 * len(set(skill.nist_csf) & cat_nist)
            score += 4 * len(set(skill.d3fend_techniques) & cat_d3fend)
            score += 2 * sum(
                1 for t in skill.tags if t.lower() in cat_keywords
            )
            if score > 0:
                scored.append((score, skill))

        scored.sort(key=lambda x: (-x[0], x[1].skill_id))
        result = [s for _, s in scored]
        if max_skills > 0:
            result = result[:max_skills]
        return result


def _category_subdomains(category: HuntCategory) -> frozenset[str]:
    """Resolve mukul975 subdomains for a HuntCategory. Two sources:
      1. Explicit `subdomains` field on the category (Phase C addition)
      2. Fallback table `_CATEGORY_TO_SUBDOMAINS` keyed by category name
    """
    explicit = _getattr_seq(category, "skill_subdomains")
    if explicit:
        return frozenset(explicit)
    return _CATEGORY_TO_SUBDOMAINS.get(category.name, frozenset())


def _getattr_seq(obj: object, name: str) -> tuple:
    """Best-effort tuple-like attribute read. Returns () if attribute
    missing — used while HuntCategory hasn't been extended yet (Phase C
    adds the fields)."""
    val = getattr(obj, name, None)
    if val is None:
        return ()
    if isinstance(val, (list, tuple, set, frozenset)):
        return tuple(val)
    return (val,)


def _load_skill_file(skill_md: Path) -> "SkillRef | None":
    """Parse one SKILL.md → SkillRef, or None on failure."""
    try:
        text = skill_md.read_text(encoding="utf-8")
    except OSError as exc:
        logger.warning("DiskSkillLoader: can't read %s: %s", skill_md, exc)
        return None
    if not text.startswith("---"):
        return None
    end = text.find("\n---", 4)
    if end < 0:
        return None
    fm_text = text[4:end].strip()
    body = text[end + 4 :].lstrip("\n")
    fm = _parse_skill_yaml(fm_text)
    if not fm.get("name"):
        return None
    return SkillRef(
        skill_id=fm["name"],
        name=fm["name"],
        summary=(fm.get("description") or "").strip(),
        body=body,
        subdomain=str(fm.get("subdomain") or ""),
        tags=tuple(fm.get("tags") or ()),
        mitre_attack=tuple(fm.get("mitre_attack") or ()),
        nist_csf=tuple(fm.get("nist_csf") or ()),
        d3fend_techniques=tuple(fm.get("d3fend_techniques") or ()),
        atlas_techniques=tuple(fm.get("atlas_techniques") or ()),
    )


def _parse_skill_yaml(text: str) -> dict:
    """Minimal YAML parser — same shape as scripts/vendor_skills.py.
    Handles `key: value` and `key:\\n- item\\n- item` (list items at
    any indent, including column 0 as mukul975 frontmatter uses).
    NOT general."""
    import re
    result: dict = {}
    current_list: list | None = None
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        # List item — any indent including column 0
        m = re.match(r"^\s*-\s+(.+)$", raw_line)
        if m and current_list is not None:
            current_list.append(m.group(1).strip().strip("'\""))
            continue
        # New top-level key (no leading whitespace)
        if ":" in raw_line and not raw_line.startswith(" "):
            key, _, value = raw_line.partition(":")
            key = key.strip()
            value = value.strip()
            if not value:
                current_list = []
                result[key] = current_list
            else:
                result[key] = value.strip("'\"")
                current_list = None
    return result


# ── Process-wide default ─────────────────────────────────────────────


_DEFAULT_LOADER: DiskSkillLoader | None = None


def default_skill_loader() -> SkillLoader:
    """Return the singleton DiskSkillLoader pointing at
    `backend/data/skills/`. NullSkillLoader is returned if that
    directory is missing (e.g. dev clone without vendored skills)."""
    global _DEFAULT_LOADER
    if _DEFAULT_LOADER is not None:
        return _DEFAULT_LOADER
    # Path lookup:`backend/data/skills/` relative to this file
    here = Path(__file__).resolve()
    skills_dir = here.parent.parent.parent.parent.parent / "data" / "skills"
    if not skills_dir.is_dir():
        logger.warning(
            "default_skill_loader: %s not vendored — using NullSkillLoader. "
            "Run `python -m scripts.vendor_skills` to populate.",
            skills_dir,
        )
        return NullSkillLoader()
    _DEFAULT_LOADER = DiskSkillLoader.from_directory(skills_dir)
    return _DEFAULT_LOADER


def reset_default_skill_loader() -> None:
    """For tests — drop the singleton."""
    global _DEFAULT_LOADER
    _DEFAULT_LOADER = None
