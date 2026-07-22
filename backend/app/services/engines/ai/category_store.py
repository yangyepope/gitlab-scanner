"""DB-backed AI HuntCategory store (FEAT-017 phase A).

Makes the AI scan's category set editable + frontend-visible without a
restart. Three concerns:

  - `load_hunt_categories()` — read the enabled rows and rebuild
    `HuntCategory` objects; **falls back to the code constants when the
    table is empty** (fresh / test DB), so behavior is unchanged until the
    table is populated.
  - `seed_builtin_categories()` — idempotent, per-name insert of the
    builtin categories from the code constants. Runs on startup so the
    defaults become visible/editable; existing rows (user edits) are never
    overwritten.
  - `row_to_hunt_category()` / `_row_values()` — pure (de)serialization
    between `AiHuntCategoryRow` and `HuntCategory`.

The AI engine reads via `load_hunt_categories()` each scan, so edits made
through the admin API apply on the next scan (hot-reload, no invalidate
needed — same shape as the per-scan `detect_llm_usage` category append).
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AiHuntCategoryRow
from app.services.rules.registry import CATEGORY_TO_QUERIES

from .categories import DEFAULT_CATEGORIES, OWASP_LLM_TOP10, HuntCategory


def _row_values(
    cat: HuntCategory, *, is_llm: bool, sort_order: int, source: str = "builtin",
) -> dict:
    """Serialize a HuntCategory to AiHuntCategoryRow column kwargs.

    The reference-rule mapping comes from the category's own
    owasp_refs/cwes/asvs_chapters when set, else from the legacy
    CATEGORY_TO_QUERIES table keyed by name (builtins).
    """
    q = CATEGORY_TO_QUERIES.get(cat.name, {})
    return {
        "name": cat.name,
        "enabled": True,
        "is_llm_category": is_llm,
        "system_prompt": cat.system_prompt,
        "user_prompt_template": cat.user_prompt_template,
        "prompt_version": cat.prompt_version,
        "skill_subdomains": list(cat.skill_subdomains),
        "mitre_attack_techniques": list(cat.mitre_attack_techniques),
        "nist_csf_subcategories": list(cat.nist_csf_subcategories),
        "d3fend_techniques": list(cat.d3fend_techniques),
        "skill_keywords": list(cat.skill_keywords),
        "owasp_refs": list(cat.owasp_refs) or list(q.get("owasp", [])),
        "cwes": list(cat.cwes) or list(q.get("cwes", [])),
        "asvs_chapters": list(cat.asvs_chapters) or list(q.get("asvs_chapters", [])),
        "source": source,
        "sort_order": sort_order,
    }


def row_to_hunt_category(row: AiHuntCategoryRow) -> HuntCategory:
    """Rebuild a HuntCategory from a DB row."""
    return HuntCategory(
        name=row.name,
        system_prompt=row.system_prompt,
        user_prompt_template=row.user_prompt_template,
        prompt_version=row.prompt_version,
        skill_subdomains=tuple(row.skill_subdomains or ()),
        mitre_attack_techniques=tuple(row.mitre_attack_techniques or ()),
        nist_csf_subcategories=tuple(row.nist_csf_subcategories or ()),
        d3fend_techniques=tuple(row.d3fend_techniques or ()),
        skill_keywords=tuple(row.skill_keywords or ()),
        owasp_refs=tuple(row.owasp_refs or ()),
        cwes=tuple(row.cwes or ()),
        asvs_chapters=tuple(row.asvs_chapters or ()),
    )


async def load_hunt_categories(
    session: AsyncSession,
) -> tuple[list[HuntCategory], list[HuntCategory]]:
    """Return `(base_categories, llm_categories)` from enabled DB rows.

    `base` = enabled rows with is_llm_category=False (always run).
    `llm`  = enabled rows with is_llm_category=True (appended only when
             the scanned code is detected to use an LLM).

    Empty table → fall back to the code constants
    `(DEFAULT_CATEGORIES, OWASP_LLM_TOP10)` so a fresh/unseeded DB behaves
    exactly like before this feature.
    """
    rows = (
        await session.scalars(
            select(AiHuntCategoryRow)
            .where(AiHuntCategoryRow.enabled.is_(True))
            .order_by(AiHuntCategoryRow.sort_order, AiHuntCategoryRow.name)
        )
    ).all()
    if not rows:
        return list(DEFAULT_CATEGORIES), list(OWASP_LLM_TOP10)
    base = [row_to_hunt_category(r) for r in rows if not r.is_llm_category]
    llm = [row_to_hunt_category(r) for r in rows if r.is_llm_category]
    return base, llm


async def seed_builtin_categories(session: AsyncSession) -> int:
    """Idempotently insert the builtin categories from code constants.

    Per-name: a builtin already present (by name) is left untouched, so
    user edits (prompt changes, enable/disable) are preserved across
    restarts. Returns the number of rows inserted. Caller commits.
    """
    existing = set(
        (await session.scalars(select(AiHuntCategoryRow.name))).all()
    )
    now = datetime.now()
    inserted = 0
    ordered = [(c, False) for c in DEFAULT_CATEGORIES] + [
        (c, True) for c in OWASP_LLM_TOP10
    ]
    for idx, (cat, is_llm) in enumerate(ordered):
        if cat.name in existing:
            continue
        session.add(
            AiHuntCategoryRow(
                updated_at=now,
                updated_by="seed",
                **_row_values(cat, is_llm=is_llm, sort_order=idx),
            )
        )
        inserted += 1
    return inserted
