"""Application settings — loaded from environment variables via pydantic-settings.

Convention follows fastapi/full-stack-fastapi-template: a single `Settings`
class with one global `settings` instance imported from `app.core.config`.
"""
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration.

    All values are read from environment variables (or a `.env` file at the
    project root). See `.env.example` for the full list of supported variables.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="ignore",
    )

    # ── Project metadata ──────────────────────────────────────────
    PROJECT_NAME: str = "GitLab Security Scanner"
    API_PREFIX: str = "/api"

    # ── Webhook (inbound from GitLab) ─────────────────────────────
    # X-Gitlab-Token expected on each incoming webhook. If empty, validation
    # is DISABLED — only safe for local dev / testing.
    WEBHOOK_SECRET: str | None = None
    # ── Admin REST API token (#180) ──────────────────────────────
    # Shared secret used by `X-Admin-Token` header on all `/api/v1/admin/*`
    # endpoints. omniapi backend (the management console) holds this token
    # and forwards admin actions (triage, list findings, scan trigger).
    # If unset, all admin endpoints respond 503.
    SCANNER_ADMIN_TOKEN: str | None = None

    # ── GitLab API (outbound from scanner) ────────────────────────
    # Group Access Token. read_api + read_repository is enough for scanning
    # and group discovery; creating webhooks (group import, FEAT-030) also
    # needs the `api` (write) scope.
    GITLAB_URL: str = "https://gitlab.com"
    GITLAB_ACCESS_TOKEN: str | None = None
    # Group to enumerate when GitLab Search API (Elasticsearch) is not
    # available — used by artifact_discovery to find a missing SNAPSHOT's
    # producer repo. Leave empty to skip enumeration fallback.
    GITLAB_DISCOVERY_GROUP: str | None = None

    # Public base URL of THIS scanner as reachable from GitLab, e.g.
    # "https://scanner.example.com". Group import (FEAT-030) points created
    # webhooks at f"{SCANNER_PUBLIC_URL}{API_PREFIX}/webhook". If unset,
    # import/sync still register services but SKIP webhook creation.
    SCANNER_PUBLIC_URL: str | None = None

    # ── Manifest ─────────────────────────────────────────────────
    # Path to the YAML manifest describing service groups.
    # If empty, the scanner starts with no services known.
    MANIFEST_PATH: str | None = None

    # ── HTTP server ──────────────────────────────────────────────
    HOST: str = "0.0.0.0"
    PORT: int = 8000

    # ── Logging ──────────────────────────────────────────────────
    LOG_LEVEL: str = Field(default="INFO", pattern="^(DEBUG|INFO|WARNING|ERROR|CRITICAL)$")

    # ── Source pulling (SourceProvider) ──────────────────────────
    # Where pulled repos are cached locally.
    CACHE_DIR: str = "/var/cache/gitlab-scanner"

    # Max number of concurrent GitLab archive downloads.
    MAX_CONCURRENT_PULLS: int = Field(default=5, ge=1, le=64)

    # Per-pull HTTP timeout (seconds).
    PULL_TIMEOUT_SECONDS: int = Field(default=300, ge=10)

    # Hard ceiling on a single repo archive size (MB). Larger → fail the pull.
    MAX_REPO_SIZE_MB: int = Field(default=5000, ge=1)

    # Cache soft limit (GB) — triggers background LRU cleanup. (Not yet implemented.)
    CACHE_SOFT_LIMIT_GB: int = Field(default=50, ge=1)

    # Cache hard limit (GB) — refuses new pulls when reached. (Not yet implemented.)
    CACHE_HARD_LIMIT_GB: int = Field(default=100, ge=1)

    # Minimum free disk percentage required before pulling. Below this → refuse.
    DISK_FREE_MIN_PCT: float = Field(default=10.0, ge=0.0, le=100.0)

    # ── Scan scheduling (coordinator) ────────────────────────────
    # How many services may scan at the same time. The ScanCoordinator gates
    # every scan dispatch (webhook fan-out, admin trigger, group scheduler)
    # through this cap; extra services queue until a slot frees. Default 1 =
    # strictly one service scanned at a time (easiest to reason about / watch
    # from the console). Read live on each dispatch / slot release, so a
    # console change applies to still-queued services without a restart.
    MAX_CONCURRENT_SCANS: int = Field(default=1, ge=1, le=32)

    # ── Scan run heartbeat / stale sweep (FEAT-010) ──────────────
    # A per-scan task refreshes scan_runs.last_heartbeat this often so a
    # live-but-slow scan isn't mistaken for a dead one.
    SCAN_HEARTBEAT_INTERVAL_SECONDS: int = Field(default=60, ge=5)
    # A running row whose heartbeat (or started_at, if never beaten) is older
    # than this is swept to status='timed_out'. Must comfortably exceed the
    # longest blocking section between beats (sync extractors occupy the loop),
    # so default is generous (30 min).
    SCAN_HEARTBEAT_TIMEOUT_SECONDS: int = Field(default=1800, ge=60)
    # How often the background sweeper scans for stale running rows.
    SCAN_STALE_SWEEP_INTERVAL_SECONDS: int = Field(default=120, ge=10)
    # Master switch for the background sweeper (disable in tests / one-shots).
    SCAN_STALE_SWEEP_ENABLED: bool = True
    # On startup, any scan_runs still 'running' are orphans from a crash/restart.
    # They're always reconciled to 'interrupted' immediately (no 30-min blind
    # window); when this is True they're also re-dispatched to resume from their
    # checkpoints (ai_plan_runs / interface_risk_runs) so a restart mid-scan
    # continues instead of silently dropping the scan (FIX-009).
    SCAN_RESUME_ON_STARTUP: bool = True

    # ── Database ─────────────────────────────────────────────────
    # SQLAlchemy async URL. Examples:
    #   postgresql+asyncpg://scanner:scanner@db:5432/scanner    (production)
    #   sqlite+aiosqlite:///./scanner.db                         (local dev)
    #   sqlite+aiosqlite:///:memory:                             (tests)
    DATABASE_URL: str = "sqlite+aiosqlite:///./scanner.db"

    # SQLAlchemy connection pool. Postgres only; ignored for SQLite.
    DB_POOL_SIZE: int = Field(default=5, ge=1)
    DB_POOL_MAX_OVERFLOW: int = Field(default=10, ge=0)

    # Echo all SQL to logs. Useful for debugging, noisy in prod.
    DB_ECHO: bool = False

    # ── LLM (knowledge classifier, future AI post-processing) ─────
    # Anthropic API key. If empty, LLM-backed classifier is disabled and
    # the md discovery falls back to convention-only docs.
    ANTHROPIC_API_KEY: str | None = None

    # Claude model used by the md classifier. Cheap-tier by default; the
    # classifier task is tiny and doesn't need a big model.
    LLM_CLASSIFIER_MODEL: str = "claude-haiku-4-5-20251001"

    # Anthropic API base URL — override for proxies / staging.
    LLM_API_BASE: str = "https://api.anthropic.com"

    # Per-call timeout (seconds) for LLM classification.
    LLM_TIMEOUT_SECONDS: float = Field(default=15.0, ge=1.0)

    # Max number of candidate .md files classified in parallel.
    LLM_CLASSIFIER_CONCURRENCY: int = Field(default=4, ge=1, le=32)

    # ── Interface risk classification (task: risk phase) ──────────────
    # A pre-engine LLM phase that fills ServiceInterfaceRow.risk_level /
    # sensitivity / op_type / business_summary so the AI engine + UI can
    # prioritize high-risk endpoints. Rule-prefilter handles obvious-low
    # endpoints (error pages, actuator) with zero tokens; the rest go to a
    # cheap-tier model, one call per interface (NOT × categories).
    INTERFACE_RISK_CLASSIFY_ENABLED: bool = True
    LLM_RISK_CLASSIFIER_MODEL: str = "claude-haiku-4-5-20251001"
    RISK_CLASSIFIER_CONCURRENCY: int = Field(default=4, ge=1, le=32)
    RISK_CLASSIFIER_MAX_CODE_CHARS: int = Field(default=8000, ge=1000)

    # ── System profile (系统画像 / FEAT) ──────────────────────────────
    # A per-service system-level view synthesized at the end of a scan:
    # framework/tech-stack (derived), tech flow, attack-surface aggregate
    # (references service_interfaces), risk aggregate (references findings),
    # plus an AI narrative. One AI synthesis call per scan; disable to skip.
    SYSTEM_PROFILE_ENABLED: bool = True
    # Empty → fall back to AI_ENGINE_MODEL (the main scan model). Override to
    # a cheaper/stronger model independently of the scan engine.
    SYSTEM_PROFILE_MODEL: str = ""

    # ── LLM-assisted interface extraction gap-fill (task: D) ──────────
    # Regex extractors stay the precise fast path; this opt-in pass runs an
    # LLM over only the "suspicious gap" files (controllers where regex
    # found 0 routes, or router-registration style) to catch non-standard
    # routing the regex misses. Off by default — adds LLM cost per scan.
    LLM_EXTRACTION_GAPFILL_ENABLED: bool = False
    LLM_EXTRACTION_MODEL: str = "claude-sonnet-4-6"
    LLM_EXTRACTION_MAX_FILES: int = Field(default=40, ge=1)
    LLM_EXTRACTION_MAX_FILE_CHARS: int = Field(default=40_000, ge=1000)

    # ── Scan engines ─────────────────────────────────────────────
    # Semgrep — rules to apply. `p/default` is Semgrep's curated default
    # pack and gives ~3.5x more findings than `p/security-audit` on our
    # codebase (empirically validated on the 9-service IAM monorepo).
    # Add more registry packs (e.g. "p/java", "p/owasp-top-ten") to widen
    # recall; total scan time stays under 10s/service.
    SEMGREP_RULES: list[str] = Field(default_factory=lambda: ["p/default"])

    # Path/name of the semgrep executable (on PATH by default; the Docker
    # image bakes it in). Override when it lives at a non-standard location.
    SEMGREP_BINARY: str = "semgrep"

    # Per-scan timeout (seconds). Semgrep on a service-sized repo usually
    # finishes in <60s; 300s gives ample headroom for large monorepo modules.
    SEMGREP_TIMEOUT_SECONDS: int = Field(default=300, ge=10)

    # If Semgrep is missing from PATH / fails to start, log a warning but
    # don't fail the whole scan. (ADR-0012 §5 — failure-isolated engines.)
    SEMGREP_OPTIONAL: bool = True

    # ── Trivy (vuln / IaC / secrets) ─────────────────────────────
    # Trivy `fs` mode scans dependencies (CVE), Dockerfiles (IaC misconfig),
    # and source files (secrets). One subprocess, three engines of coverage.
    TRIVY_SCANNERS: list[str] = Field(default_factory=lambda: ["vuln", "misconfig", "secret"])
    # Path/name of the trivy executable (on PATH by default).
    TRIVY_BINARY: str = "trivy"
    TRIVY_TIMEOUT_SECONDS: int = Field(default=600, ge=10)   # CVE DB pulls can be slow
    TRIVY_OPTIONAL: bool = True
    # Severity filter; pass values Trivy understands: UNKNOWN/LOW/MEDIUM/HIGH/CRITICAL.
    # Empty list → report all.
    TRIVY_SEVERITY: list[str] = Field(default_factory=lambda: ["MEDIUM", "HIGH", "CRITICAL"])

    # ── CodeQL (call graph + future security suite) ──────────────
    # CodeQL builds a relational code-fact database that we query with
    # custom .ql queries. ADR-0015 §5: primary use is call-graph
    # extraction; security suite is Phase 2 add-on.
    CODEQL_BINARY: str = "codeql"
    CODEQL_DB_CACHE_DIR: str = "/var/cache/gitlab-scanner/codeql-db"
    CODEQL_BUILD_TIMEOUT_SECONDS: int = Field(default=1200, ge=60)   # 20 min for slow services
    # Query timeout — `*-security-extended.qls` (default) runs 100+ queries
    # over the whole DB; enterprise multi-module repos commonly need
    # 15-25 min. 1800s leaves headroom; override via env when needed, or
    # swap to a smaller suite (e.g. `java-code-scanning.qls`) via
    # CODEQL_SECURITY_SUITE_JAVA.
    CODEQL_QUERY_TIMEOUT_SECONDS: int = Field(default=1800, ge=10)
    # Soft memory budget (MB) passed to `codeql database create/analyze`
    # via --ram ("try hard to keep footprint below"). 0 = omit (CodeQL
    # auto-sizes from host RAM — the right default on an unconstrained
    # container). Set explicitly on cgroup-limited hosts where CodeQL
    # mis-detects available memory. NOTE: --ram does NOT directly set JVM
    # -Xmx; the "max heap size is only 1800 MB / not caching stages"
    # message is a NON-FATAL perf warning (query-stage caching disabled)
    # and only clears at a high --ram (~8 GB), so we don't force one —
    # OOM risk under concurrency outweighs the caching speedup.
    CODEQL_RAM_MB: int = Field(default=0, ge=0)
    # If codeql binary is missing, fall back to StubCallGraphProvider so the
    # AI engine still produces something (just file-scoped, not call-graph).
    CODEQL_OPTIONAL: bool = True
    # Languages we know how to build DBs for (codeql DB build is per-language).
    CODEQL_SUPPORTED_LANGUAGES: list[str] = Field(
        default_factory=lambda: [
            "java", "python", "javascript", "typescript", "go", "csharp", "ruby",
        ]
    )
    # Default security query suite per language. Suite IDs are the
    # canonical ones shipped with CodeQL — see
    # https://docs.github.com/en/code-security/code-scanning/about-codeql
    # `*-code-scanning.qls` is what GitHub Code Scanning runs by default —
    # ~50 high-confidence queries, completes in ~5-10 min on a 200-file
    # multi-module Java repo. `*-security-extended.qls` adds ~100 more
    # recall-oriented queries but commonly takes 30+ min on enterprise
    # codebases (we saw 1800s timeout on aam-parent). Override via env
    # when you want extended recall and have the time budget.
    CODEQL_SECURITY_SUITE_JAVA:       str = "java-code-scanning.qls"
    CODEQL_SECURITY_SUITE_PYTHON:     str = "python-code-scanning.qls"
    CODEQL_SECURITY_SUITE_JAVASCRIPT: str = "javascript-code-scanning.qls"
    CODEQL_SECURITY_SUITE_GO:         str = "go-code-scanning.qls"
    CODEQL_SECURITY_SUITE_CSHARP:     str = "csharp-code-scanning.qls"
    CODEQL_SECURITY_SUITE_RUBY:       str = "ruby-code-scanning.qls"

    # ── codebase-memory call graph (DISC option C) ──────────────────────
    # Local code knowledge graph (tree-sitter + LSP call resolution) used
    # as the PRIMARY call-graph provider for the AI engine's Java scope,
    # ahead of CodeQL. Structural only (no taint/data-flow) — does not
    # replace the CodeQL security suite. Degrades to [] (→ CodeQL → Stub)
    # when the binary is missing or a call fails. `mode=fast` indexing keeps
    # type-aware CALLS resolution while skipping similarity/semantic passes.
    MEMORY_GRAPH_BINARY: str = "codebase-memory-mcp"
    # One-off index build per service source tree. Linux kernel (28M LOC)
    # indexes in ~3 min; our enterprise Java repos are far smaller.
    MEMORY_GRAPH_INDEX_TIMEOUT_SECONDS: int = Field(default=600, ge=10)
    # Per-interface graph query — cheap (graph is pre-built), seconds.
    MEMORY_GRAPH_QUERY_TIMEOUT_SECONDS: int = Field(default=60, ge=5)
    # CALLS traversal depth from a handler (handler → service → repo → ...).
    MEMORY_GRAPH_MAX_DEPTH: int = Field(default=3, ge=1, le=10)
    # Safety cap on reachable methods per interface (assemble_code_bundle
    # also truncates by chars; this bounds the query result set).
    MEMORY_GRAPH_MAX_REACHABLE: int = Field(default=200, ge=1)
    # Where the tool writes its per-project graph `.db` files. The binary
    # keys its data dir off $HOME (`$HOME/.cache/codebase-memory-mcp/`), so
    # the provider injects HOME=<this dir> into ONLY the memory subprocess
    # (never the scanner's real HOME — .m2 / claude CLI stay put). Defaults
    # under CACHE_DIR so it lands on the managed scanner-cache volume, next
    # to codeql-db, and is covered by the DISK_FREE_MIN_PCT guard — NOT on
    # the ephemeral container layer where it would grow unbounded/uncapped.
    MEMORY_GRAPH_CACHE_DIR: str = "/var/cache/gitlab-scanner/memory-graph"
    # RealScanner is a process singleton, so the provider's project cache
    # accumulates one graph per scanned (repo, sha) for the container's
    # whole lifetime. This LRU bound keeps at most N graphs on disk: after
    # each new index the oldest surplus graph is delete_project'd. Graphs
    # are throwaway derived scope-data (rebuilt on demand), so eviction only
    # costs a re-index if that exact code_root is scanned again. Keep it
    # comfortably above peak concurrent service scans so an in-flight graph
    # is never the eviction target.
    MEMORY_GRAPH_CACHE_MAX_PROJECTS: int = Field(default=16, ge=1)

    # ── Java build (for SpotBugs / future SCA — ADR-0015 §5 pattern) ──
    # Compile Java sources to bytecode so SpotBugs / Find-Sec-Bugs can
    # run on the classes. Auto-detects pom.xml vs build.gradle*.
    JAVA_BUILD_MAVEN_BINARY:    str = "mvn"
    JAVA_BUILD_GRADLE_BINARY:   str = "gradle"
    JAVA_BUILD_TIMEOUT_SECONDS: int = Field(default=900, ge=60)   # 15 min
    JAVA_BUILD_OPTIONAL:        bool = True

    # ── SpotBugs + Find-Sec-Bugs (Java bytecode SAST) ─────────────
    # SpotBugs CLI runs against compiled `.class` files. Find-Sec-Bugs
    # is its security plugin (taint flow for SQLi/XSS/SSRF/etc.).
    SPOTBUGS_BINARY:            str = "spotbugs"
    # Path to the Find-Sec-Bugs JAR. Empty = run without plugin (core
    # SpotBugs only, less security coverage). Override via env.
    SPOTBUGS_FINDSECBUGS_JAR:   str = ""
    SPOTBUGS_TIMEOUT_SECONDS:   int = Field(default=600, ge=10)
    SPOTBUGS_OPTIONAL:          bool = True
    # Effort level: min / less / default / more / max. Higher → slower + recall up.
    SPOTBUGS_EFFORT:            str = Field(default="max", pattern="^(min|less|default|more|max)$")

    # ── Trufflehog (deep secrets scanner) ──────────────────────────
    # 800+ detector types vs Trivy's ~100; cross-engine corroboration
    # (ADR-0016) merges overlapping findings into HIGH groups. We run
    # in filesystem mode — no git history walk — because SourceFetcher
    # pulls GitLab's archive.tar.gz (no .git/).
    TRUFFLEHOG_BINARY:          str = "trufflehog"
    TRUFFLEHOG_TIMEOUT_SECONDS: int = Field(default=600, ge=10)
    TRUFFLEHOG_OPTIONAL:        bool = True
    # When true, Trufflehog will attempt to authenticate each found
    # credential against its provider (AWS / GitHub / etc) to confirm
    # it's live. Adds outbound traffic — leave OFF in air-gapped or
    # policy-restricted environments. Default OFF.
    TRUFFLEHOG_VERIFY:          bool = False
    # When true, Trufflehog reports ONLY secrets that verified live.
    # Massive FP reduction, but misses non-verifiable types (private
    # keys, generic high-entropy strings). Default OFF (max recall).
    TRUFFLEHOG_ONLY_VERIFIED:   bool = False

    # ── OWASP Dependency-Check (CVE scanner — ADR-0018) ───────────
    # Scans dependency manifests (pom.xml, package-lock.json,
    # requirements.txt, go.mod, .csproj, Gemfile.lock, ...) for known
    # CVEs against NVD + GHSA + Sonatype OSS Index. Complements Trivy's
    # built-in vuln scanner — cross-engine corroboration (ADR-0016)
    # merges agreed CVE hits into HIGH confidence groups.
    DEPENDENCY_CHECK_BINARY:          str = "dependency-check"
    # NVD DB cache. Persisted via docker volume `dc-data` so the ~200 MB
    # download isn't repeated across container restarts. Empty value =
    # DC's default `<install>/data/` (ephemeral inside container — bad).
    DEPENDENCY_CHECK_DATA_DIR:        str = "/var/cache/dependency-check"
    # NVD API key. Without one, NIST rate-limits to 1 req/30s and the
    # first sync takes 4+ hours. With one, ~10 min. Get a free key at
    # https://nvd.nist.gov/developers/request-an-api-key.
    DEPENDENCY_CHECK_NVD_API_KEY:     str | None = None
    # Per-scan timeout. DC includes a (possibly slow) NVD sync window
    # before the actual analyze — 30 min default covers worst case.
    DEPENDENCY_CHECK_TIMEOUT_SECONDS: int = Field(default=1800, ge=60)
    DEPENDENCY_CHECK_OPTIONAL:        bool = True

    # ── Bandit (Python-specific SAST) ─────────────────────────────
    # Python security linter (AST-based). Ships as a pyproject dep, so the
    # binary is on PATH — no download. Complements Semgrep's generic pack
    # with dedicated Python B-code checks + CWE tags; corroboration
    # (ADR-0016) groups overlapping HIGH hits. Auto-skips on non-Python repos.
    BANDIT_BINARY:            str = "bandit"
    BANDIT_TIMEOUT_SECONDS:   int = Field(default=300, ge=10)
    BANDIT_OPTIONAL:          bool = True

    # ── Retire.js (known-vulnerable JS/Node dependencies) ─────────
    # Detects front-end libs + npm deps with public CVEs, incl. *vendored*
    # JS files (a committed old jquery.min.js) that lockfile scanners miss.
    # npm package → requires Node.js on PATH; auto-skips when absent or on
    # repos with no JS. Corroborates Trivy / Dependency-Check on CVE.
    RETIRE_BINARY:            str = "retire"
    RETIRE_TIMEOUT_SECONDS:   int = Field(default=300, ge=10)
    RETIRE_OPTIONAL:          bool = True

    # ── Gitleaks (secrets — corroborates Trufflehog) ──────────────
    # Different rule engine than Trufflehog (regex + entropy vs 800+
    # detectors); running both and grouping agreements on file:line +
    # CWE-798 (ADR-0016) lowers each tool's individual false-negative rate.
    # Directory mode (--no-git): SourceFetcher pulls archive.tar.gz, no .git/.
    GITLEAKS_BINARY:          str = "gitleaks"
    GITLEAKS_TIMEOUT_SECONDS: int = Field(default=600, ge=10)
    GITLEAKS_OPTIONAL:        bool = True

    # ── DAST authorization (FEAT-033 / DISC-005 线二) ──────────────
    # Active DAST engines (nuclei/ZAP/sqlmap/...) send real attack payloads
    # at a running target — a fundamentally different risk profile than the
    # passive SAST engines above. Both knobs are per-project overridable
    # (project_config_store.PER_PROJECT_KEYS); the effective values gate the
    # single entry point `dast.scope.resolve_dast_target`.
    #
    # Master switch. Default OFF: no project runs DAST until explicitly
    # opted in. A missing/false value means the scope gate refuses every
    # target, so a fresh install can never accidentally attack anything.
    DAST_ENABLED: bool = False
    # Host allowlist. A service's dast_target_url is scanned ONLY if its host
    # matches an entry here. Entries are exact hosts ("staging.acme.internal")
    # or a single leading-wildcard suffix ("*.staging.acme.internal"). Empty
    # list → nothing is in scope even when DAST_ENABLED is true (fail-closed).
    DAST_SCOPE_ALLOWLIST: list[str] = Field(default_factory=list)

    # ── Nuclei (first bounded DAST engine, FEAT-034) ──────────────
    # Single Go binary (installed by bin/install-tools.sh like trivy/gitleaks;
    # no Docker-in-Docker). Runs only against a target authorized by the DAST
    # scope gate. Optional → missing binary degrades to skipped.
    NUCLEI_BINARY:            str = "nuclei"
    NUCLEI_TIMEOUT_SECONDS:   int = Field(default=1800, ge=10)
    NUCLEI_OPTIONAL:          bool = True
    # Comma-separated nuclei severities to run (empty = all). Default skips
    # the noisy `info` tier; widen via /admin/config when needed.
    NUCLEI_SEVERITY:          str = "critical,high,medium,low"
    # Optional templates dir. Empty → nuclei uses its default template path
    # (baked into the image at build time by install-tools.sh).
    NUCLEI_TEMPLATES_DIR:     str = ""

    # ── Containerized DAST engines (docker.sock, FEAT-036) ────────
    # Heavy DAST tools (ZAP/sqlmap) run as sibling containers via the
    # mounted docker.sock rather than as in-image binaries. The scanner
    # needs the docker CLI + docker group access (see docker-compose.yml).
    DAST_DOCKER_BINARY:       str = "docker"
    # Docker network for the DAST container. Empty = docker default bridge.
    # Set to the compose network (e.g. "gitlab-scanner_default") so the
    # container can reach an internal target by service name.
    DAST_DOCKER_NETWORK:      str = ""
    # Named docker volume shared between scanner and DAST containers so the
    # tool can write its report where the scanner can read it (sibling
    # containers can't bind-mount each other's filesystems). Mounted in the
    # scanner at DAST_WORK_DIR and in the DAST container at the tool's workdir.
    DAST_WORK_VOLUME:         str = "gitlab-scanner_dast-work"
    # Scanner-side mount point of DAST_WORK_VOLUME — where the scanner reads
    # tool reports written by the sibling container.
    DAST_WORK_DIR:            str = "/var/cache/dast"

    # ── OWASP ZAP (containerized DAST) ────────────────────────────
    ZAP_IMAGE:                str = "ghcr.io/zaproxy/zaproxy:stable"
    # baseline = spider + passive rules (safe); full = adds active attack
    # rules. Default baseline; operators opt into full per environment.
    ZAP_MODE:                 str = "baseline"
    ZAP_TIMEOUT_SECONDS:      int = Field(default=1800, ge=10)
    ZAP_OPTIONAL:             bool = True

    # ── sqlmap (SQL-injection DAST) ───────────────────────────────
    # Pure-Python tool (pip dep like bandit/nuclei-direct), so it runs as an
    # in-image binary — no docker.sock. Targeted active injection testing;
    # only runs against a scope-authorized target. Optional → degrade skipped.
    SQLMAP_BINARY:            str = "sqlmap"
    SQLMAP_TIMEOUT_SECONDS:   int = Field(default=1800, ge=10)
    SQLMAP_OPTIONAL:          bool = True
    # Crawl depth for endpoint discovery (0 = only the given URL). level/risk
    # are sqlmap's test breadth/aggressiveness (1-5 / 1-3).
    SQLMAP_CRAWL_DEPTH:       int = Field(default=2, ge=0, le=10)
    SQLMAP_LEVEL:             int = Field(default=1, ge=1, le=5)
    SQLMAP_RISK:              int = Field(default=1, ge=1, le=3)


    # AI + AgentSkills engine implements ADR-0012 §2 — targeted scanning
    # for SAST-weak categories (business logic / authz / multi-step).
    # If no API key is configured, the engine returns status="skipped"
    # gracefully.
    AI_ENGINE_MODEL: str = "claude-sonnet-4-6"
    # ADR-0015 §7 — dual-pass: a second independent pass with a stronger
    # model for cross-validation. Sonnet (fast/cheap) + Opus (deep) findings
    # land as separate engine rows; cross-engine agreement raises confidence.
    AI_ENGINE_OPUS_MODEL: str = "claude-opus-4-8"
    AI_ENGINE_DUAL_PASS: bool = True
    AI_ENGINE_TIMEOUT_SECONDS: float = Field(default=300.0, ge=5.0)
    AI_ENGINE_CONCURRENCY: int = Field(default=3, ge=1, le=16)
    # Adversarial verification — for each detected finding, run a second
    # LLM call whose prompt asks it to REFUTE the finding (looks for
    # service-layer cleanups, framework guards, single-admin context
    # exclusions). Refuted findings are dropped. Doubles AI calls,
    # significantly raises precision. Off by default — turn on when
    # operator has quota + wants to cut FPs (task #179).
    AI_ENGINE_VERIFY: bool = False
    # Selective verification (FEAT-023): when verify is ON, only findings
    # whose severity is in this comma-separated set get the adversarial
    # second pass. Default = all severities (unchanged behavior). Narrow to
    # e.g. "CRITICAL,HIGH" to cut ~2-3x AI time — lower-severity findings are
    # kept as-is (no scan verdict), skipping their refutation call.
    AI_ENGINE_VERIFY_SEVERITIES: str = "CRITICAL,HIGH,MEDIUM,LOW"
    # File-level cap; controllers larger than this are split or warned.
    AI_ENGINE_MAX_FILE_CHARS: int = Field(default=40_000, ge=1_000)

    # ── AI finding review (post-process FP filter — DISC-002) ────────
    # A post-processing pass that re-judges TOOL-engine SAST findings
    # (Semgrep / SpotBugs / CodeQL) using call-graph reachability + an
    # adversarial refutation prompt, writing `layer=post_process` verdicts.
    # Enabled by default so tool-engine SAST noise (e.g. unrestricted-request-
    # mapping on error controllers) is FP-filtered on every scan; the admin
    # /scan `review` flag can still override per-scan.
    AI_FINDING_REVIEW_ENABLED: bool = True
    # Which tool engines' findings get reviewed. CVE/secret engines
    # (trivy / dependency_check / trufflehog) are intentionally excluded —
    # their "false positive" semantics differ (reachability, not pattern
    # misjudgment). AI-engine findings are handled by the scan-layer
    # verifier, not here.
    AI_FINDING_REVIEW_ENGINES: str = "semgrep,spotbugs,codeql"
    # Model for the review pass — defaults to the same Sonnet as the main
    # AI engine. Override to a cheaper/stronger model as quota dictates.
    AI_FINDING_REVIEW_MODEL: str = "claude-sonnet-4-6"
    AI_FINDING_REVIEW_CONCURRENCY: int = Field(default=3, ge=1, le=16)
    # A false_positive verdict at THIS confidence (or higher) auto-closes
    # the finding (status=closed, closed_reason=ai_false_positive). Lower-
    # confidence FPs keep the finding open + only attach the verdict.
    AI_FINDING_REVIEW_AUTOCLOSE_CONFIDENCE: str = Field(
        default="high", pattern="^(high|medium|low)$",
    )

    # Which AI client backend to use. Three implementations:
    #   - "anthropic_http" — direct Messages API via httpx (default; needs key)
    #   - "claude_cli"     — spawn `claude --print` subprocess per call. Lets
    #                        scanner reuse the operator's Claude Code OAuth
    #                        token without exhausting the raw API quota (gateway
    #                        token category limits apply per-route on Anthropic
    #                        side). See [[anthropic-gateway]] memory.
    #   - "openai_compat"  — OpenAI-compatible /v1/chat/completions endpoint
    LLM_CLIENT_TYPE: str = "anthropic_http"
    CLAUDE_CLI_BINARY: str = "claude"


settings = Settings()
