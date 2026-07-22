"""Runtime configuration store — DB-backed overrides on the `settings` singleton.

Lets the security-platform admin console change configuration (GitLab token,
engine toggles, AI models, …) without editing `.env` or restarting the
container. Overrides live in the `app_config` table (one row per changed
Settings field) and are pushed onto the process-wide `settings` singleton,
validated against each field's pydantic type + constraints.

Hot-reload model (see plan / ADR): most engine config is baked when
`RealScanner._build_default_engines` constructs the engines once per process.
After a config write the admin route calls `app.state.invalidate_scanner()`,
which drops the memoized RealScanner so the next scan rebuilds its engines and
re-reads `settings`. A few fields (`SCANNER_ADMIN_TOKEN`, review flags, …) are
read per-request/per-scan and take effect immediately. Fields read only at
process startup (DB URL, HOST/PORT, LOG_LEVEL, MANIFEST_PATH, WEBHOOK_SECRET)
are flagged `requires_restart` — the override is stored + applied to the
singleton, but only fully takes effect on the next restart.

Internal platform: values (including tokens/keys) are stored and returned in
plaintext — no masking.
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Annotated, Any

from pydantic import TypeAdapter
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, settings
from app.db.models import AppConfigRow

logger = logging.getLogger(__name__)


# Settings fields that are only read at process startup and cannot be
# hot-reloaded by rebuilding the scanner (server bind, logging, DB engine,
# app-factory-time reads). Overrides still persist + apply to the singleton,
# but the admin API flags them so the operator knows a restart is needed.
_RESTART_KEYS: frozenset[str] = frozenset({
    "DATABASE_URL", "DB_POOL_SIZE", "DB_POOL_MAX_OVERFLOW", "DB_ECHO",
    "HOST", "PORT", "LOG_LEVEL",
    "MANIFEST_PATH", "PROJECT_NAME", "API_PREFIX",
    "WEBHOOK_SECRET",
})

# key -> category. Only keys listed here are readable/writable via the admin
# API; anything else is rejected. Category drives grouping in the UI.
_CATEGORY: dict[str, str] = {
    # ── access: credentials + endpoints ──────────────────────────
    "GITLAB_URL": "access",
    "GITLAB_ACCESS_TOKEN": "access",
    "GITLAB_DISCOVERY_GROUP": "access",
    "SCANNER_PUBLIC_URL": "access",
    "WEBHOOK_SECRET": "access",
    "SCANNER_ADMIN_TOKEN": "access",
    "ANTHROPIC_API_KEY": "access",
    "LLM_API_BASE": "access",
    "DEPENDENCY_CHECK_NVD_API_KEY": "access",
    # ── engines: SAST/CVE/secret engine toggles + params ──────────
    "SEMGREP_RULES": "engines",
    "SEMGREP_TIMEOUT_SECONDS": "engines",
    "SEMGREP_OPTIONAL": "engines",
    "TRIVY_SCANNERS": "engines",
    "TRIVY_SEVERITY": "engines",
    "TRIVY_TIMEOUT_SECONDS": "engines",
    "TRIVY_OPTIONAL": "engines",
    "TRUFFLEHOG_TIMEOUT_SECONDS": "engines",
    "TRUFFLEHOG_OPTIONAL": "engines",
    "TRUFFLEHOG_VERIFY": "engines",
    "TRUFFLEHOG_ONLY_VERIFIED": "engines",
    "DEPENDENCY_CHECK_TIMEOUT_SECONDS": "engines",
    "DEPENDENCY_CHECK_OPTIONAL": "engines",
    "BANDIT_TIMEOUT_SECONDS": "engines",
    "BANDIT_OPTIONAL": "engines",
    "RETIRE_TIMEOUT_SECONDS": "engines",
    "RETIRE_OPTIONAL": "engines",
    "GITLEAKS_TIMEOUT_SECONDS": "engines",
    "GITLEAKS_OPTIONAL": "engines",
    "DAST_ENABLED": "engines",
    "DAST_SCOPE_ALLOWLIST": "engines",
    "NUCLEI_TIMEOUT_SECONDS": "engines",
    "NUCLEI_OPTIONAL": "engines",
    "NUCLEI_SEVERITY": "engines",
    "NUCLEI_TEMPLATES_DIR": "engines",
    "ZAP_IMAGE": "engines",
    "ZAP_MODE": "engines",
    "ZAP_TIMEOUT_SECONDS": "engines",
    "ZAP_OPTIONAL": "engines",
    "DAST_DOCKER_NETWORK": "engines",
    "SQLMAP_TIMEOUT_SECONDS": "engines",
    "SQLMAP_OPTIONAL": "engines",
    "SQLMAP_CRAWL_DEPTH": "engines",
    "SQLMAP_LEVEL": "engines",
    "SQLMAP_RISK": "engines",
    "CODEQL_OPTIONAL": "engines",
    "CODEQL_BUILD_TIMEOUT_SECONDS": "engines",
    "CODEQL_QUERY_TIMEOUT_SECONDS": "engines",
    "CODEQL_RAM_MB": "engines",
    "CODEQL_SUPPORTED_LANGUAGES": "engines",
    "CODEQL_SECURITY_SUITE_JAVA": "engines",
    "CODEQL_SECURITY_SUITE_PYTHON": "engines",
    "CODEQL_SECURITY_SUITE_JAVASCRIPT": "engines",
    "CODEQL_SECURITY_SUITE_GO": "engines",
    "CODEQL_SECURITY_SUITE_CSHARP": "engines",
    "CODEQL_SECURITY_SUITE_RUBY": "engines",
    "SPOTBUGS_TIMEOUT_SECONDS": "engines",
    "SPOTBUGS_OPTIONAL": "engines",
    "SPOTBUGS_EFFORT": "engines",
    "JAVA_BUILD_TIMEOUT_SECONDS": "engines",
    "JAVA_BUILD_OPTIONAL": "engines",
    # ── ai: models, dual-pass, review, classifiers, client ────────
    "AI_ENGINE_MODEL": "ai",
    "AI_ENGINE_OPUS_MODEL": "ai",
    "AI_ENGINE_DUAL_PASS": "ai",
    "AI_ENGINE_VERIFY": "ai",
    "AI_ENGINE_VERIFY_SEVERITIES": "ai",
    "AI_ENGINE_TIMEOUT_SECONDS": "ai",
    "AI_ENGINE_CONCURRENCY": "ai",
    "AI_ENGINE_MAX_FILE_CHARS": "ai",
    "AI_FINDING_REVIEW_ENABLED": "ai",
    "AI_FINDING_REVIEW_ENGINES": "ai",
    "AI_FINDING_REVIEW_MODEL": "ai",
    "AI_FINDING_REVIEW_CONCURRENCY": "ai",
    "AI_FINDING_REVIEW_AUTOCLOSE_CONFIDENCE": "ai",
    "INTERFACE_RISK_CLASSIFY_ENABLED": "ai",
    "LLM_RISK_CLASSIFIER_MODEL": "ai",
    "RISK_CLASSIFIER_CONCURRENCY": "ai",
    "RISK_CLASSIFIER_MAX_CODE_CHARS": "ai",
    "SYSTEM_PROFILE_ENABLED": "ai",
    "SYSTEM_PROFILE_MODEL": "ai",
    "LLM_CLASSIFIER_MODEL": "ai",
    "LLM_CLASSIFIER_CONCURRENCY": "ai",
    "LLM_TIMEOUT_SECONDS": "ai",
    "LLM_EXTRACTION_GAPFILL_ENABLED": "ai",
    "LLM_EXTRACTION_MODEL": "ai",
    "LLM_EXTRACTION_MAX_FILES": "ai",
    "LLM_EXTRACTION_MAX_FILE_CHARS": "ai",
    "LLM_CLIENT_TYPE": "ai",
    # ── resources: concurrency + size/disk limits ────────────────
    "MAX_CONCURRENT_PULLS": "resources",
    "MAX_CONCURRENT_SCANS": "resources",
    "PULL_TIMEOUT_SECONDS": "resources",
    "MAX_REPO_SIZE_MB": "resources",
    "CACHE_SOFT_LIMIT_GB": "resources",
    "CACHE_HARD_LIMIT_GB": "resources",
    "DISK_FREE_MIN_PCT": "resources",
    "MEMORY_GRAPH_INDEX_TIMEOUT_SECONDS": "resources",
    "MEMORY_GRAPH_QUERY_TIMEOUT_SECONDS": "resources",
    "MEMORY_GRAPH_MAX_DEPTH": "resources",
    "MEMORY_GRAPH_MAX_REACHABLE": "resources",
    "MEMORY_GRAPH_CACHE_MAX_PROJECTS": "resources",
    # ── infra: binaries, paths, DB, server (mostly restart) ───────
    "DATABASE_URL": "infra",
    "DB_POOL_SIZE": "infra",
    "DB_POOL_MAX_OVERFLOW": "infra",
    "DB_ECHO": "infra",
    "HOST": "infra",
    "PORT": "infra",
    "LOG_LEVEL": "infra",
    "MANIFEST_PATH": "infra",
    "PROJECT_NAME": "infra",
    "API_PREFIX": "infra",
    "CACHE_DIR": "infra",
    "SEMGREP_BINARY": "infra",
    "TRIVY_BINARY": "infra",
    "CODEQL_BINARY": "infra",
    "CODEQL_DB_CACHE_DIR": "infra",
    "MEMORY_GRAPH_BINARY": "infra",
    "MEMORY_GRAPH_CACHE_DIR": "infra",
    "SPOTBUGS_BINARY": "infra",
    "SPOTBUGS_FINDSECBUGS_JAR": "infra",
    "TRUFFLEHOG_BINARY": "infra",
    "DEPENDENCY_CHECK_BINARY": "infra",
    "DEPENDENCY_CHECK_DATA_DIR": "infra",
    "BANDIT_BINARY": "infra",
    "RETIRE_BINARY": "infra",
    "GITLEAKS_BINARY": "infra",
    "JAVA_BUILD_MAVEN_BINARY": "infra",
    "JAVA_BUILD_GRADLE_BINARY": "infra",
    "CLAUDE_CLI_BINARY": "infra",
}


class ConfigError(ValueError):
    """Raised for an unknown config key or a value that fails validation."""


def is_known(key: str) -> bool:
    return key in _CATEGORY


def requires_restart(key: str) -> bool:
    return key in _RESTART_KEYS


def _coerce(key: str, value: Any) -> Any:
    """Validate `value` against the Settings field's type + constraints.

    Reuses the field's own pydantic annotation and constraint metadata
    (Ge/Le/pattern) so admin input can't set an out-of-range or wrong-typed
    value that the env path would have rejected.
    """
    field = Settings.model_fields.get(key)
    if field is None:
        raise ConfigError(f"unknown config key: {key}")
    ann = field.annotation
    if field.metadata:
        # Rebuild the constrained type: Annotated[T, Ge(...), Le(...), ...]
        ann = Annotated[(ann, *field.metadata)]
    try:
        return TypeAdapter(ann).validate_python(value)
    except Exception as exc:  # pydantic ValidationError et al.
        raise ConfigError(f"invalid value for {key}: {exc}") from exc


def apply_to_settings(overrides: dict[str, Any]) -> None:
    """Validate + push overrides onto the process-wide `settings` singleton."""
    for key, value in overrides.items():
        if not is_known(key):
            # Skip silently on load (a stale row for a removed field shouldn't
            # crash startup); writes go through _coerce which rejects unknowns.
            logger.warning("config_store: ignoring unknown override key %r", key)
            continue
        setattr(settings, key, _coerce(key, value))


async def load_overrides(session: AsyncSession) -> dict[str, Any]:
    """Read all persisted overrides from `app_config`."""
    rows = (await session.execute(select(AppConfigRow))).scalars().all()
    return {r.key: r.value for r in rows}


async def apply_startup_overrides(session: AsyncSession) -> dict[str, Any]:
    """Load overrides from DB and apply to the singleton. Returns them."""
    overrides = await load_overrides(session)
    if overrides:
        apply_to_settings(overrides)
        logger.info("config_store: applied %d runtime override(s)", len(overrides))
    return overrides


async def set_overrides(
    session: AsyncSession,
    updates: dict[str, Any],
    updated_by: str | None = None,
) -> list[str]:
    """Validate, persist (upsert) and apply a batch of overrides.

    Returns the list of keys touched that require a restart to fully take
    effect. Raises ConfigError (→ 400) on any unknown key or invalid value;
    validation runs for ALL keys before any write, so a bad key aborts the
    whole batch (no partial application).
    """
    # Validate everything first — all-or-nothing.
    coerced = {key: _coerce(key, val) for key, val in updates.items()}

    # Naive local datetime — matches every other table in this codebase
    # (scan_resume.py etc.); the columns are TIMESTAMP WITHOUT TIME ZONE,
    # and asyncpg rejects offset-aware datetimes for them (Postgres-only
    # failure that SQLite-backed tests can't catch).
    now = datetime.now()
    for key, value in coerced.items():
        row = await session.get(AppConfigRow, key)
        if row is None:
            session.add(AppConfigRow(
                key=key, value=value, updated_at=now, updated_by=updated_by,
            ))
        else:
            row.value = value
            row.updated_at = now
            row.updated_by = updated_by
    await session.flush()

    apply_to_settings(coerced)
    return [k for k in coerced if requires_restart(k)]


async def delete_override(session: AsyncSession, key: str) -> bool:
    """Remove an override row so the field falls back to env/default.

    Returns True if a row existed. Note: the live `settings` singleton keeps
    the last applied value until the process restarts (re-reading the env
    value would require rebuilding Settings) — the admin API surfaces this as
    requires_restart.
    """
    if not is_known(key):
        raise ConfigError(f"unknown config key: {key}")
    row = await session.get(AppConfigRow, key)
    if row is None:
        return False
    await session.delete(row)
    await session.flush()
    return True


def describe(overrides: dict[str, Any]) -> list[dict[str, Any]]:
    """Build the GET /admin/config payload: every configurable field with its
    current effective value and metadata. `overrides` is the set of keys
    currently persisted in app_config (for the is_overridden flag).
    """
    out: list[dict[str, Any]] = []
    for key, category in _CATEGORY.items():
        field = Settings.model_fields.get(key)
        type_name = str(field.annotation) if field is not None else "unknown"
        out.append({
            "key": key,
            "category": category,
            "value": getattr(settings, key, None),
            "is_overridden": key in overrides,
            "requires_restart": requires_restart(key),
            "type": type_name,
        })
    return out
