# Tool and Vulnerability Data Freshness

## Status

Accepted (2026-06-15)

## Context

The scanner depends on three layers of "things that go stale":

1. **OSS binary tools** — Trivy, Trufflehog, CodeQL, SpotBugs,
   Find-Sec-Bugs, OWASP Dependency-Check. Each cuts releases on its
   own schedule (typically 4-12 per year). Old versions miss newer
   detectors and CVE fixes in the tool itself.
2. **Python dependencies** — Semgrep, FastAPI, SQLAlchemy, asyncpg,
   etc. Mostly minor/patch bumps; security-relevant ones (Semgrep
   especially) ship new rules and detectors.
3. **CVE / vulnerability data** — NVD, GHSA, OSV.dev, Trivy DB,
   CodeQL query packs. This data changes daily as new CVEs are
   published; staleness here directly degrades detection.

Without policy, all three layers drift. The platform's "maximum
recall" goal is meaningless if the tools are 6 months behind.

A second-order concern: the OWASP Dependency-Check NVD sync is brutal
without an NVD API key. First sync is ~4 hours due to NIST's 1 req/30s
rate limit on anonymous clients. With a free API key it drops to ~10
minutes. The choice of "should we require a key, or just let the slow
path work" was real.

## Decision

### 1. Three layers, three update mechanisms

| Layer | Source of truth | Update mechanism |
|---|---|---|
| Binary OSS tools | `bin/install-tools.sh` `*_VERSION` vars | **Renovate** weekly PRs |
| Python deps | `backend/pyproject.toml` | **Dependabot** weekly PRs |
| CVE / vuln data | (runtime, per tool) | Tool's own auto-sync, persisted via Docker volumes |

Renovate and Dependabot deliberately don't overlap:
- Dependabot has no extractor for our `bin/install-tools.sh` shell vars.
- Renovate could handle pip too, but Dependabot is simpler and battle-
  tested for Python.

### 2. Renovate's regex manager binds tool versions

`bin/install-tools.sh` carries one `# renovate: datasource=... depName=...`
annotation directly above each `*_VERSION=` line. Renovate's
`customManagers.regex` reads them and opens version-bump PRs.

```bash
# renovate: datasource=github-releases depName=aquasecurity/trivy
TRIVY_VERSION="${TRIVY_VERSION:-0.71.1}"
```

All binary tool PRs are grouped into one weekly batch (`groupSlug:
scanner-tools`) — each bump triggers a full toolchain Docker rebuild,
batching saves 10+ minutes per week.

### 3. Manual fallback: `bin/check-tool-updates.sh`

Renovate is the automated path, but anyone can run
`./bin/check-tool-updates.sh` to get an instant "is anything behind?"
report. Useful for:
- Fresh clones (Renovate hasn't run yet)
- Air-gapped environments where Renovate isn't reachable
- Pre-release sanity checks ("are we current before this scan?")

Exits non-zero if any pin is stale, so CI can fail-loud.

### 4. CVE database refresh is each tool's job, NOT ours

We don't reimplement NVD sync, vuln-DB pulls, or CVE-feed parsing.
Each tool handles its own data:

- **Trivy**: auto-pulls vuln DB on each `trivy fs` (`--skip-db-update`
  to disable). Cached at `/root/.cache/trivy` → docker volume
  `trivy-cache`.
- **Dependency-Check**: auto-syncs NVD per scan (4-hour window dedup).
  Cached at `/var/cache/dependency-check` → docker volume `dc-data`.
- **CodeQL**: query libraries are bundled with the CLI — bumping the
  CodeQL bundle version (Renovate-managed) updates the queries.
- **Semgrep**: rule packs fetched from registry per run.

### 5. NVD API key is encouraged, not required

`DEPENDENCY_CHECK_NVD_API_KEY` is a Settings field with `None` default.
- Without the key: first sync takes 4+ hours (NIST rate-limits to
  1 req/30s). Subsequent incremental syncs in the 4-hour window
  cost a few seconds.
- With the key: first sync ~10 minutes, incremental ~30 seconds.

Key sits in `.env` (gitignored). Documented in `.env.example` with
the request URL.

## Consequences

### Pros

- Three layers, three single sources of truth — no contradiction
  between Docker, install-tools.sh, and pyproject.toml.
- Renovate's regex manager keeps the shell-script approach (which is
  itself a deliberate choice) from becoming a maintenance burden.
- Docker volumes persist NVD data across container restarts — first
  cold-start is slow, subsequent ones are fast.
- `bin/check-tool-updates.sh` gives humans a one-command staleness
  view without depending on Renovate having run.

### Cons

- Two automation systems (Renovate + Dependabot). Both need to be
  enabled in the repo settings; missing one leaves a layer to drift.
- The grouped Renovate PR for tool bumps means rebuilds happen in
  batches. If one tool's new release breaks something, all bumps in
  the same week need to be split apart manually.
- NVD API key is a secret each deployment must provision. Default of
  "no key" means the first prod scan can take 4 hours.

### Not in scope

- Internal/private CVE feeds: companies running internal advisory
  databases would plug them in as a separate data source, not into
  our Dep-Check pipeline. Out of Phase 1.
- Checksum-pinning of binary downloads. The `install-tools.sh` script
  trusts HTTPS only; for air-gapped or compliance-restricted use, a
  separate sha256-pinning lock file would be needed.
- Container image vuln scanning. We scan source, not the runtime
  image; CI for the scanner image itself is a separate concern.

## Related

- ADR-0017 — OSS tool distribution (the install-tools.sh + two-stage
  Docker setup this freshness story sits on top of)
- `bin/install-tools.sh` — version pins + Renovate annotations
- `bin/check-tool-updates.sh` — manual staleness check
- `.github/dependabot.yml` — Python deps automation
- `renovate.json` — binary tools automation
