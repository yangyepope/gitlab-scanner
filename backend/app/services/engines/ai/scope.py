"""Per-interface scope assembly for AIEngine — ADR-0015 §4.

When the AI scans an interface, it needs to see not just the controller's
handler method, but ALL code transitively reachable from that handler.
That "scope" is what gets bundled into the LLM prompt.

  Interface (controller method) → call graph traversal → reachable methods
                                                    → bundle their source

Phase 1 ships:
  - `CallGraphProvider` Protocol — pluggable graph backend
  - `StubCallGraphProvider`      — Phase 1 placeholder; returns just the
                                    handler's source file (whole-file scope).
                                    Over-approximates but gets per-interface
                                    attribution working immediately.

Future:
  - `CodeQLCallGraphProvider` — runs custom CodeQL query, returns precise
                                 transitively reachable methods with line
                                 ranges. Replaces stub when CodeQL is online.
  - Cross-service extension — when a reachable method calls a Feign client,
                               also pull in the target service's handler scope.

The `InterfaceScope` data shape is the contract between assembler and
AIEngine. Both stub and CodeQL provider produce the same shape.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from app.db.models import ServiceInterfaceRow

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ReachableMethod:
    """One method reachable from an interface's handler."""

    fqn: str                  # com.x.ServiceClass.methodName
    file_path: str            # relative to code_root
    start_line: int
    end_line: int


@dataclass
class InterfaceScope:
    """The code AI sees when scanning one interface."""

    interface_id: int
    handler_fqn: str
    http_method: str
    path: str
    file_path: str
    reachable: list[ReachableMethod] = field(default_factory=list)
    code_bundle: str = ""     # assembled source (post `assemble_code_bundle`)
    truncated: bool = False   # True if scope was clipped to max_chars

    @property
    def short_label(self) -> str:
        return f"{self.http_method} {self.path}"


class CallGraphProvider(Protocol):
    """Returns the list of methods reachable from `interface`'s handler.

    Implementations:
      - StubCallGraphProvider: handler's whole file
      - CodeQLCallGraphProvider (future): true call graph
    """

    async def reachable_from(
        self, *, code_root: Path, interface: ServiceInterfaceRow
    ) -> list[ReachableMethod]: ...


# ── Stub provider — Phase 1 default ──────────────────────────────────


class StubCallGraphProvider:
    """Phase 1 stand-in for CodeQL.

    Returns the WHOLE handler file as the reachable scope — a single
    ReachableMethod spanning the entire file. Coarse but functional:
    findings get attributed to the interface, and AI sees enough context
    to reason about the handler.

    Limitations vs real call graph:
      - No transitive reachability (service / repo / util methods not seen)
      - No cross-service via Feign
      - Other interfaces in the same file are also visible (over-share)

    Both limitations are fine for Phase 1 bootstrap; CodeQL replaces this.
    """

    async def reachable_from(
        self, *, code_root: Path, interface: ServiceInterfaceRow
    ) -> list[ReachableMethod]:
        if not interface.file_path:
            return []
        abs_path = code_root / interface.file_path
        if not abs_path.is_file():
            return []
        try:
            n_lines = sum(1 for _ in abs_path.open("r", encoding="utf-8",
                                                   errors="replace"))
        except OSError as exc:
            logger.debug("stub call graph: read failed %s: %s", abs_path, exc)
            return []

        return [ReachableMethod(
            fqn=interface.handler or "(unknown)",
            file_path=interface.file_path,
            start_line=1,
            end_line=max(1, n_lines),
        )]


# ── Scope assembly ──────────────────────────────────────────────────


def assemble_code_bundle(
    code_root: Path,
    reachable: list[ReachableMethod],
    *,
    max_chars: int = 60_000,
) -> tuple[str, bool]:
    """Read source for each ReachableMethod and concatenate into one blob.

    Format (per ADR-0015 §4):

      // ── <fqn> (<file>:<start>-<end>) ──
      <code>

      // ── <next fqn> ...
      ...

    Returns (bundle_str, truncated). If `max_chars` is hit, later
    methods are dropped and truncated=True.
    """
    chunks: list[str] = []
    consumed = 0
    truncated = False

    for m in reachable:
        try:
            abs_path = code_root / m.file_path
            text = abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            logger.debug("scope: read failed %s: %s", m.file_path, exc)
            continue

        lines = text.splitlines()
        sliced = "\n".join(lines[m.start_line - 1 : m.end_line])

        header = f"// ── {m.fqn} ({m.file_path}:{m.start_line}-{m.end_line}) ──\n"
        block = header + sliced + "\n"

        remaining = max_chars - consumed
        if len(block) > remaining:
            # Either include a TRUNCATED version of this block (so the
            # bundle isn't empty) and stop, or skip and stop. We prefer
            # the former so the AI sees SOMETHING for the interface.
            truncated = True
            if remaining > len(header) + 200:
                # Leave room for header + a marker + some code
                code_budget = remaining - len(header) - len("\n// ... [truncated]\n")
                truncated_block = header + sliced[:max(0, code_budget)] + "\n// ... [truncated]\n"
                chunks.append(truncated_block)
                consumed += len(truncated_block)
            logger.warning(
                "scope: truncated at %d chars (dropping %d remaining methods)",
                max_chars, len(reachable) - reachable.index(m) - 1,
            )
            break

        chunks.append(block)
        consumed += len(block)

    return ("\n".join(chunks), truncated)


async def build_scope(
    code_root: Path,
    interface: ServiceInterfaceRow,
    *,
    provider: CallGraphProvider,
    max_chars: int = 60_000,
) -> InterfaceScope:
    """End-to-end: ask provider for reachable methods, then bundle source.

    Returns an InterfaceScope ready to feed into the AI prompt.
    """
    reachable = await provider.reachable_from(
        code_root=code_root, interface=interface,
    )
    bundle, truncated = assemble_code_bundle(
        code_root, reachable, max_chars=max_chars,
    )
    return InterfaceScope(
        interface_id=interface.id,
        handler_fqn=interface.handler or "(unknown)",
        http_method=interface.http_method,
        path=interface.path,
        file_path=interface.file_path or "",
        reachable=reachable,
        code_bundle=bundle,
        truncated=truncated,
    )


# ── Fallback provider — primary + secondary ──────────────────────────


class FallbackCallGraphProvider:
    """Try `primary`; if it returns empty (e.g. CodeQL binary missing,
    build failed, query failed), fall back to `secondary`.

    Why "empty == failed":
      - Our call-graph.ql has a reflexive `s = t` clause, so any handler
        successfully processed by CodeQL always has at least one
        ReachableMethod (itself). Zero edges means CodeQL didn't produce
        any output for this handler — either failed entirely or doesn't
        know about this handler.
      - Stub provider returns whole-file scope which is over-permissive
        but never empty (unless the handler's source file is missing too).

    This composite is the natural default for production: CodeQL when
    available, Stub when not, with no manual switch.
    """

    def __init__(
        self,
        primary: CallGraphProvider,
        secondary: CallGraphProvider,
    ) -> None:
        self._primary = primary
        self._secondary = secondary

    async def reachable_from(
        self, *, code_root: Path, interface: ServiceInterfaceRow
    ) -> list[ReachableMethod]:
        try:
            primary_result = await self._primary.reachable_from(
                code_root=code_root, interface=interface,
            )
        except Exception:
            logger.exception(
                "FallbackCallGraphProvider: primary raised, using secondary"
            )
            primary_result = []
        if primary_result:
            return primary_result
        return await self._secondary.reachable_from(
            code_root=code_root, interface=interface,
        )


# ── Language-aware dispatch (ADR-0015 §5 — multi-language AI scope) ──


# File extension → language tag. Mirrors `dispatch.detector._EXT_TO_LANG`
# but kept local to keep scope.py self-contained.
_EXT_TO_LANG: dict[str, str] = {
    "java":   "java",
    "kt":     "kotlin",     # CodeQL bundles Kotlin under the Java DB
    "kts":    "kotlin",
    "scala":  "scala",
    "py":     "python",
    "pyi":    "python",
    "js":     "javascript",
    "mjs":    "javascript",
    "cjs":    "javascript",
    "jsx":    "javascript",
    "ts":     "typescript",
    "tsx":    "typescript",
    "go":     "go",
    "rs":     "rust",
    "rb":     "ruby",
    "php":    "php",
    "cs":     "csharp",
}


def _language_of(interface: ServiceInterfaceRow) -> str | None:
    """Infer a language tag from the interface's file_path extension."""
    if not interface.file_path:
        return None
    suffix = Path(interface.file_path).suffix.lstrip(".").lower()
    return _EXT_TO_LANG.get(suffix)


class LanguageAwareCallGraphProvider:
    """Route each interface to a language-specific call-graph provider.

    Constructor:
      - providers: mapping `{language_tag: CallGraphProvider}`
      - default: fallback for any language not in the map (typically
        `StubCallGraphProvider` so non-CodeQL languages still produce
        a whole-file scope).

    Phase 1 production wiring (see RealScanner._build_default_engines):
        LanguageAwareCallGraphProvider(
            providers={
                "java":   FallbackCallGraphProvider(
                              primary=CodeQLCallGraphProvider(language="java"),
                              secondary=StubCallGraphProvider(),
                          ),
                "kotlin": (same as java — CodeQL bundles them)
            },
            default=StubCallGraphProvider(),
        )

    When per-language CodeQL queries land for Python/JS/TS/Go, registering
    them is a one-line `providers["python"] = ...` change here — the AI
    engine doesn't need to know.
    """

    def __init__(
        self,
        providers: dict[str, CallGraphProvider],
        default: CallGraphProvider,
    ) -> None:
        self._providers = dict(providers)
        self._default = default

    def register(self, language: str, provider: CallGraphProvider) -> None:
        """Add or replace the provider for `language`."""
        self._providers[language] = provider

    async def reachable_from(
        self, *, code_root: Path, interface: ServiceInterfaceRow
    ) -> list[ReachableMethod]:
        language = _language_of(interface)
        chosen = self._providers.get(language) if language else None
        if chosen is None:
            chosen = self._default
        return await chosen.reachable_from(
            code_root=code_root, interface=interface,
        )
