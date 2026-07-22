"""Engine catalog — declarative metadata for the console's Engines page.

The scan engines themselves are code-plugged (each implements the
`ScanEngine` protocol and is registered in
`RealScanner._build_default_engines`). This module adds a thin, declarative
layer describing each engine for the admin console: display name, kind, the
Settings keys that configure it, and how to compute its live health
(binary present? in the active roster?).

`build_engine_catalog()` reads the live `settings` singleton and returns one
entry per engine — the data behind `GET /api/admin/engines`. It does NOT
construct engines (no side effects); a tripwire test
(`test_engine_catalog_matches_roster`) asserts every engine actually
registered in `_build_default_engines` has a catalog entry here, so adding a
new engine without describing it turns CI red rather than silently missing
from the console.

New engine → add its `EngineMeta` here (name == the engine's `engine_name`),
list its config keys (must also be in `config_store._CATEGORY` under
"engines"), and the console shows it automatically.
"""
from __future__ import annotations

import shutil
from dataclasses import dataclass

from app.core.config import settings


@dataclass(frozen=True)
class EngineMeta:
    name: str                    # == engine's engine_name (dedup/cost axis)
    display: str
    kind: str                    # sast | cve | secrets | dataflow | ai
    config_keys: list[str]
    optional_key: str | None = None   # Settings *_OPTIONAL flag, if any
    binary_key: str | None = None     # Settings *_BINARY path, if subprocess
    dual_pass_gated: bool = False     # active only when AI_ENGINE_DUAL_PASS


# Order here == display order in the console.
ENGINE_CATALOG: list[EngineMeta] = [
    EngineMeta(
        name="semgrep", display="Semgrep", kind="sast",
        optional_key="SEMGREP_OPTIONAL", binary_key="SEMGREP_BINARY",
        config_keys=["SEMGREP_RULES", "SEMGREP_TIMEOUT_SECONDS", "SEMGREP_OPTIONAL"],
    ),
    EngineMeta(
        name="trivy", display="Trivy", kind="cve",
        optional_key="TRIVY_OPTIONAL", binary_key="TRIVY_BINARY",
        config_keys=["TRIVY_SCANNERS", "TRIVY_SEVERITY", "TRIVY_TIMEOUT_SECONDS", "TRIVY_OPTIONAL"],
    ),
    EngineMeta(
        name="bandit", display="Bandit", kind="sast",
        optional_key="BANDIT_OPTIONAL", binary_key="BANDIT_BINARY",
        config_keys=["BANDIT_TIMEOUT_SECONDS", "BANDIT_OPTIONAL"],
    ),
    EngineMeta(
        name="trufflehog", display="Trufflehog", kind="secrets",
        optional_key="TRUFFLEHOG_OPTIONAL", binary_key="TRUFFLEHOG_BINARY",
        config_keys=["TRUFFLEHOG_TIMEOUT_SECONDS", "TRUFFLEHOG_OPTIONAL",
                     "TRUFFLEHOG_VERIFY", "TRUFFLEHOG_ONLY_VERIFIED"],
    ),
    EngineMeta(
        name="gitleaks", display="Gitleaks", kind="secrets",
        optional_key="GITLEAKS_OPTIONAL", binary_key="GITLEAKS_BINARY",
        config_keys=["GITLEAKS_TIMEOUT_SECONDS", "GITLEAKS_OPTIONAL"],
    ),
    EngineMeta(
        name="dependency_check", display="OWASP Dependency-Check", kind="cve",
        optional_key="DEPENDENCY_CHECK_OPTIONAL", binary_key="DEPENDENCY_CHECK_BINARY",
        config_keys=["DEPENDENCY_CHECK_TIMEOUT_SECONDS", "DEPENDENCY_CHECK_OPTIONAL"],
    ),
    EngineMeta(
        name="retire", display="Retire.js", kind="cve",
        optional_key="RETIRE_OPTIONAL", binary_key="RETIRE_BINARY",
        config_keys=["RETIRE_TIMEOUT_SECONDS", "RETIRE_OPTIONAL"],
    ),
    EngineMeta(
        name="codeql", display="CodeQL", kind="dataflow",
        optional_key="CODEQL_OPTIONAL", binary_key="CODEQL_BINARY",
        config_keys=["CODEQL_OPTIONAL", "CODEQL_BUILD_TIMEOUT_SECONDS",
                     "CODEQL_QUERY_TIMEOUT_SECONDS", "CODEQL_RAM_MB",
                     "CODEQL_SUPPORTED_LANGUAGES"],
    ),
    EngineMeta(
        name="spotbugs", display="SpotBugs + FindSecBugs", kind="sast",
        optional_key="SPOTBUGS_OPTIONAL", binary_key="SPOTBUGS_BINARY",
        config_keys=["SPOTBUGS_TIMEOUT_SECONDS", "SPOTBUGS_OPTIONAL",
                     "SPOTBUGS_EFFORT", "JAVA_BUILD_TIMEOUT_SECONDS", "JAVA_BUILD_OPTIONAL"],
    ),
    EngineMeta(
        name="ai_sonnet", display="AI — Sonnet(主扫描)", kind="ai",
        config_keys=["AI_ENGINE_MODEL", "AI_ENGINE_VERIFY", "AI_ENGINE_VERIFY_SEVERITIES",
                     "AI_ENGINE_CONCURRENCY", "AI_ENGINE_TIMEOUT_SECONDS",
                     "AI_ENGINE_MAX_FILE_CHARS"],
    ),
    EngineMeta(
        name="ai_opus", display="AI — Opus(深审 / 双-pass)", kind="ai",
        dual_pass_gated=True,
        config_keys=["AI_ENGINE_OPUS_MODEL", "AI_ENGINE_DUAL_PASS"],
    ),
]


def _binary_present(meta: EngineMeta) -> bool:
    """Health probe: can this engine actually run in the current environment?"""
    if meta.kind == "ai":
        # AI has no binary — "present" means an LLM client is reachable.
        if settings.LLM_CLIENT_TYPE == "claude_cli":
            return shutil.which(settings.CLAUDE_CLI_BINARY) is not None
        return bool(settings.ANTHROPIC_API_KEY or settings.LLM_API_BASE)
    if meta.binary_key is None:
        return True
    # which() resolves both bare names on PATH and absolute paths.
    return shutil.which(getattr(settings, meta.binary_key)) is not None


def build_engine_catalog() -> list[dict]:
    """One entry per engine for `GET /admin/engines` (reads live settings)."""
    out: list[dict] = []
    for meta in ENGINE_CATALOG:
        enabled = (
            settings.AI_ENGINE_DUAL_PASS if meta.dual_pass_gated else True
        )
        out.append({
            "name": meta.name,
            "display": meta.display,
            "kind": meta.kind,
            "enabled": enabled,
            "binary_present": _binary_present(meta),
            "optional": (
                bool(getattr(settings, meta.optional_key))
                if meta.optional_key else False
            ),
            "config_keys": list(meta.config_keys),
        })
    return out
