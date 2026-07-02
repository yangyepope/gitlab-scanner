"""Parse a SECURITY.md / ai-context doc into structured deployment tags.

This is *NOT* a classifier — it's a best-effort heuristic parser that
extracts what an operator already wrote in markdown sections. Idea:
the operator-authored doc already has the structure (see aam-parent's
SECURITY.md); we just lift its claims out as hard constraints for AI
audit, instead of letting the raw md drift into the noise of business
context.

Recognised section headers (case-insensitive, with or without numbering):
  - "部署模型" / "deployment model"          → deployment_model
  - "认证机制" / "auth mechanism" / "认证"   → auth_mechanism
  - "在范围内" / "in scope" / "应该发现"     → in_scope (list)
  - "范围外" / "不在范围内" / "out of scope" → out_of_scope (list)
  - "已知误报" / "known false positives"     → known_fps (list)
  - "默认值" / "known defaults" / "硬编码"    → known_defaults (dict)

Failure semantics: if a section is missing / unparseable, the
corresponding field stays empty. The caller then falls back to dumping
the raw md in the AI prompt as it does today (no behaviour regression).
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Iterable

logger = logging.getLogger(__name__)


@dataclass
class DeploymentContext:
    """Structured tags extracted from an ai-context markdown doc.

    Every field is optional — empty means 'doc didn't say'. Caller
    decides whether to fall back to raw md or skip the doc entirely.
    """
    source_path: str = ""
    deployment_model: str = ""          # 'single_admin' | 'multi_tenant' | 'public' | free-text
    auth_mechanism: str = ""            # free-text 1-line summary
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    known_fps: list[str] = field(default_factory=list)
    known_defaults: dict[str, str] = field(default_factory=dict)

    def is_empty(self) -> bool:
        """True when nothing parsed — caller should fall back to raw md."""
        return not (
            self.deployment_model or self.auth_mechanism
            or self.in_scope or self.out_of_scope
            or self.known_fps or self.known_defaults
        )

    def to_prompt_block(self) -> str:
        """Render as a tight, AI-readable hard-constraints block.

        Designed to sit at the TOP of the AI user-prompt — anything
        below it should defer to these statements when in conflict.
        """
        if self.is_empty():
            return ""
        lines = ["# HARD CONSTRAINTS — apply before pattern matching"]
        if self.source_path:
            lines.append(f"_(extracted from `{self.source_path}`)_")
        lines.append("")
        if self.deployment_model:
            lines.append(f"- **Deployment model**: {self.deployment_model}")
        if self.auth_mechanism:
            lines.append(f"- **Auth mechanism**: {self.auth_mechanism}")
        if self.known_defaults:
            lines.append("- **Public/default values that count as exposed secrets**:")
            for k, v in self.known_defaults.items():
                lines.append(f"    - `{k}` = `{v}`")
        if self.in_scope:
            lines.append("- **In-scope concerns** (audit deeply):")
            for item in self.in_scope:
                lines.append(f"    - {item}")
        if self.out_of_scope:
            lines.append("- **OUT of scope** (do NOT report findings of this kind):")
            for item in self.out_of_scope:
                lines.append(f"    - {item}")
        if self.known_fps:
            lines.append("- **Confirmed past false positives** (skip if pattern matches):")
            for item in self.known_fps:
                lines.append(f"    - {item}")
        return "\n".join(lines)


# ── parsing primitives ──────────────────────────────────────────────


# A markdown header like "## 1. 部署模型" or "### Out of scope"
_HEADER_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.+?)\s*$", re.MULTILINE)

# Patterns that identify each section by header text (case-folded, no
# digits/punctuation). Order matters: longest match wins inside categorise().
_SECTION_KEYS: dict[str, tuple[str, ...]] = {
    "deployment_model": ("deployment model", "部署模型", "deployment", "部署"),
    "auth": ("auth mechanism", "authentication", "认证机制", "认证"),
    "in_scope": ("in scope", "在范围内", "应该发现", "请汇报"),
    "out_of_scope": (
        "out of scope", "do not report", "范围外", "不在范围内",
        "不在范围", "不要报", "请不要", "请勿汇报", "请勿",
    ),
    "known_fps": ("known false positive", "已知误报", "已知不算", "误报"),
    "known_defaults": ("known default", "default value", "默认值", "硬编码默认"),
}


def _normalise_header(text: str) -> str:
    """Drop leading section numbers / punctuation / decorative chars,
    case-fold so 'Out of Scope' matches 'out of scope'."""
    t = re.sub(r"^[\s\d.、:)\-—*_]+", "", text)
    t = re.sub(r"[\*_`]+", "", t)
    return t.lower().strip()


def _categorise(header_text: str) -> str | None:
    """Map a header to one of our section keys, or None if unrecognised."""
    norm = _normalise_header(header_text)
    best: tuple[str, int] | None = None
    for key, candidates in _SECTION_KEYS.items():
        for c in candidates:
            if c in norm:
                if best is None or len(c) > best[1]:
                    best = (key, len(c))
    return best[0] if best else None


def _split_into_sections(text: str) -> list[tuple[int, str | None, str]]:
    """Return list of (header_level, section_key, body) tuples.

    Body includes all nested sub-sections up to the next header at the
    SAME OR HIGHER level. That way SECURITY.md's `## 2. 在范围内` with its
    `### 2.1 / 2.2 / ...` children all show up in the in_scope body.
    """
    matches = list(_HEADER_RE.finditer(text))
    if not matches:
        return []
    out: list[tuple[int, str | None, str]] = []
    for i, m in enumerate(matches):
        level = len(m.group(1))
        header = m.group(2)
        body_start = m.end()
        # Find the next header at the same or higher (smaller number) level
        body_end = len(text)
        for j in range(i + 1, len(matches)):
            next_level = len(matches[j].group(1))
            if next_level <= level:
                body_end = matches[j].start()
                break
        body = text[body_start:body_end].strip("\n")
        key = _categorise(header)
        out.append((level, key, body))
    return out


# ── extractors per section type ─────────────────────────────────────


_BULLET_RE = re.compile(r"^\s*[-*•]\s+(.+?)\s*$", re.MULTILINE)
_BACKTICK_RE = re.compile(r"`([^`]+)`")
_LIKELY_DEFAULT_RE = re.compile(
    # name (in backticks) ... explicit assignment marker ... value (in
    # backticks or quotes). The marker rules out incidental backtick-pairs
    # that just sit next to each other in prose like "`common-auth`
    # `AuthenticationHandlerInterceptor`" (Java class name, NOT a default).
    r"`([A-Za-z_][\w\-]*)`\s*[(（]?\s*[=:]\s*[`\"']?([\w\-./@]+)[`\"']?",
)
# An alternative form: prose like "默认值为 `paraview`" — name comes from
# nearby keywords, value is the quoted/backticked token.
_INLINE_DEFAULT_RE = re.compile(
    r"(?:默认(?:值)?(?:为)?|default(?:s)?(?:\s+to)?\s+is|硬编码默认[^`]*?)"
    r"[\s:：]*`?['\"]?([\w\-./]+)['\"]?`?",
)


def _extract_bullets(body: str, *, max_chars: int = 200) -> list[str]:
    """Pull bullet items, strip nested markdown formatting, cap each."""
    out: list[str] = []
    for m in _BULLET_RE.finditer(body):
        item = m.group(1).strip()
        # First sentence only (cut at first ':' continuation or '.')
        item = re.sub(r"\s+", " ", item)
        if len(item) > max_chars:
            item = item[:max_chars - 3] + "…"
        # Drop empty / decoration-only bullets
        if not re.search(r"[\w一-鿿]", item):
            continue
        out.append(item)
    return out


def _extract_one_liner(body: str) -> str:
    """First non-bullet line of a section, useful for short summaries."""
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("|") and line.endswith("|"):
            # Table row — try to take the rightmost cell value as a summary
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) >= 2:
                return cells[-1]
            continue
        if line.startswith(("#", "-", "*", "|")):
            continue
        return line[:200]
    return ""


def _extract_defaults_from_text(text: str) -> dict[str, str]:
    """Best-effort: find `name` = `value` style declarations inside text.

    Two patterns:
      1. `name` = `value` / `name`: `value` — explicit assignment.
      2. "默认值 ... `value`" / "default ... `value`" — prose mentioning a
         default; key is inferred from surrounding keywords. We attribute
         to a key from the same sentence if available, else 'default'.
    """
    out: dict[str, str] = {}
    for m in _LIKELY_DEFAULT_RE.finditer(text):
        name, value = m.group(1), m.group(2)
        if name.lower() in ("e.g", "ex", "example"):
            continue
        out[name] = value
    # Pattern 2 — look for inline "默认 ... `xxx`" mentions when sentence
    # also names an obvious key like 'inner-secret', 'token', 'password'.
    for sent in re.split(r"[。.;；\n]", text):
        if not re.search(
            r"默认|default|硬编码", sent, flags=re.IGNORECASE,
        ):
            continue
        # Find a quoted/backticked value
        val_m = re.search(r"[`'\"]([A-Za-z0-9_./\-]+)[`'\"]", sent)
        if not val_m:
            continue
        value = val_m.group(1)
        # Pick a key heuristically: prefer named tokens like 'inner-secret',
        # 'api-key', etc. that appear before the value.
        key_m = re.search(
            r"(inner[-_]?secret|api[-_]?key|access[-_]?token|password|"
            r"secret|token)[^`'\"]*?[`'\"]" + re.escape(value),
            sent, flags=re.IGNORECASE,
        )
        key = key_m.group(1) if key_m else "default"
        # Don't overwrite a more specific entry already present
        out.setdefault(key, value)
    return out


def _extract_table_rows(body: str) -> dict[str, str]:
    """Markdown table → {leftmost_cell: rightmost_cell}. SECURITY.md
    uses '| 维度 | 实际情况 |' style tables for deployment details."""
    out: dict[str, str] = {}
    for line in body.splitlines():
        line = line.strip()
        if not (line.startswith("|") and line.endswith("|")):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 2:
            continue
        # Skip separator rows (---)
        if all(re.match(r"^[-:\s]+$", c) for c in cells):
            continue
        # Skip header row (heuristic: first row, no value formatting)
        key = re.sub(r"[\*_`]", "", cells[0]).strip()
        val = re.sub(r"\s+", " ", cells[-1]).strip()
        if not key or not val:
            continue
        out[key] = val
    return out


# ── public entry point ──────────────────────────────────────────────


def parse_deployment_context(
    *, doc_text: str, source_path: str = "",
) -> DeploymentContext:
    """Parse a markdown ai-context doc into structured deployment tags.

    Returns an empty DeploymentContext if nothing recognisable found —
    caller checks `is_empty()` and falls back to raw-md rendering.
    """
    ctx = DeploymentContext(source_path=source_path)
    sections = _split_into_sections(doc_text)
    if not sections:
        return ctx

    # First pass: pick up deployment-model details from any table the
    # doc might have at the top (aam-parent's SECURITY.md style).
    for _, key, body in sections:
        if key == "deployment_model":
            rows = _extract_table_rows(body)
            if rows:
                # Compose a brief model summary from the table
                pieces: list[str] = []
                for k, v in rows.items():
                    if any(
                        marker in k for marker in
                        ("管理员", "终端用户", "网络位置", "外部调用方",
                         "数据敏感度", "admin", "tenant", "deployment")
                    ):
                        pieces.append(f"{k}: {v}")
                if pieces:
                    ctx.deployment_model = "; ".join(pieces)
            if not ctx.deployment_model:
                ctx.deployment_model = _extract_one_liner(body)
            ctx.known_defaults.update(_extract_defaults_from_text(body))
            break

    # Second pass: section-keyed extraction
    for _, key, body in sections:
        if key == "auth" and not ctx.auth_mechanism:
            ctx.auth_mechanism = _extract_one_liner(body)
        elif key == "in_scope":
            ctx.in_scope.extend(_extract_bullets(body))
        elif key == "out_of_scope":
            ctx.out_of_scope.extend(_extract_bullets(body))
        elif key == "known_fps":
            ctx.known_fps.extend(_extract_bullets(body))
        elif key == "known_defaults":
            new = _extract_defaults_from_text(body)
            for k, v in new.items():
                ctx.known_defaults.setdefault(k, v)

    # Last-resort sweep: even if no `known_defaults` section exists, the
    # in-scope bullets often mention default values. Extract from there too.
    if ctx.in_scope and not ctx.known_defaults:
        for line in ctx.in_scope:
            ctx.known_defaults.update(_extract_defaults_from_text(line))

    # Trim
    ctx.in_scope = ctx.in_scope[:20]
    ctx.out_of_scope = ctx.out_of_scope[:20]
    ctx.known_fps = ctx.known_fps[:20]
    return ctx


def parse_and_merge(docs: Iterable[tuple[str, str]]) -> DeploymentContext:
    """Parse multiple docs and merge their findings. Useful when a service
    has SECURITY.md + docs/ai/threat-model.md etc. Earlier docs in the
    iterable win on scalar fields; lists are concatenated."""
    merged = DeploymentContext()
    for path, text in docs:
        ctx = parse_deployment_context(doc_text=text, source_path=path)
        if ctx.is_empty():
            continue
        merged.source_path = (
            merged.source_path
            or ctx.source_path
            or path
        )
        if not merged.deployment_model:
            merged.deployment_model = ctx.deployment_model
        if not merged.auth_mechanism:
            merged.auth_mechanism = ctx.auth_mechanism
        merged.in_scope.extend(
            x for x in ctx.in_scope if x not in merged.in_scope
        )
        merged.out_of_scope.extend(
            x for x in ctx.out_of_scope if x not in merged.out_of_scope
        )
        merged.known_fps.extend(
            x for x in ctx.known_fps if x not in merged.known_fps
        )
        for k, v in ctx.known_defaults.items():
            merged.known_defaults.setdefault(k, v)
    return merged
