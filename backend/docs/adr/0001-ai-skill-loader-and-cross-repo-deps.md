# ADR 0001 — AI skill loader, cross-repo dependencies, and Claude CLI transport

**Status:** Accepted — 2026-06-18
**Authors:** scanner team
**Supersedes:** none

## Context

Three closely-related architectural choices crystallised during the
June 2026 work on aam-parent scanning. Capturing them in one ADR
because they reinforce each other.

### 1. AI engine prompt blowup

The original AIEngine sent a single hand-written system prompt for
every category. That prompt got copy-pasted into 12 categories ×
~40 interfaces = ~480 LLM calls per scan and the quality plateaued
at "shallow OWASP checklist". We wanted:

  - **Per-category methodology** (BOLA differs from SSRF differs from
    injection). Inlining 12 different prompts isn't scalable.
  - **External, versioned, well-cited knowledge** that can be
    refreshed independently from scanner code.
  - **Prompt cache friendliness** — the same big methodology block
    feeding into 40 interface scans for one category should be
    cacheable.

### 2. Cross-repo SNAPSHOT dependencies

aam-parent's `tenant-manager` module declares
`com.paraview.aam:tap-client:1.0.0-SNAPSHOT` but the jar isn't in
our maven cache — it's built by a different repo. The scan ran
silently with degraded bytecode, CodeQL had partial call graphs,
AI got truncated context, findings dropped in quality, and the
operator never knew why.

### 3. Anthropic gateway transport

The company-wide gateway (`gw-*` OAuth token) rejects the raw
Messages API for SDK callers. Knowledge classifier was making
direct `httpx.AsyncClient` calls → 403 → 7 candidate business docs
silently dropped from knowledge ingestion → AI scan had no business
context. Two independent fixes for "AI not seeing the business" needed
unification.

## Decision

### 1. Vendor a curated skill catalog; load + select per category

We vendor 159 of mukul975/Anthropic-Cybersecurity-Skills (Apache 2.0)
into `backend/data/skills/`, filtered to SAST-relevant subdomains
(API security, web app, IAM, crypto, AppSec, DevSecOps, pentesting).
Each `SKILL.md` has YAML frontmatter with MITRE ATT&CK / NIST CSF /
D3FEND / ATLAS techniques.

`HuntCategory` (now `frozen=True`) carries the matching dimensions:

```python
skill_subdomains, mitre_attack_techniques, nist_csf_subcategories,
d3fend_techniques, skill_keywords
```

`DiskSkillLoader.select()` scores every skill against the category:

  - subdomain match: 10 pt
  - per-technique intersection (MITRE, NIST, D3FEND): 8 / 4 / 4 pt
  - keyword/tag overlap: 2 pt each

Any positive score → included. No `max_skills` cap — the user
explicitly rejected truncation ("不要搞 top3 简化办，要完整"). Token
budget protects against runaway prompts (`max_methodology_block_chars`
default 60 000, greedy trim by descending score).

Per-category methodology block is built once per scan and reused
across all interfaces — Claude prompt cache (`ephemeral_1h`) holds
the system prompt warm.

`scan.py` wires `skill_loader=default_skill_loader()` into both
AIEngine instances.

### 2. Three-layer cross-repo dependency handling

Layer 1 (done, this ADR): `dependency_analyzer.py` walks pom.xml,
extracts `-SNAPSHOT` deps, cross-checks `~/.m2/repository`, emits a
prominent `⚠️ missing SNAPSHOT` warning per absent jar before
engines run. Operator sees exactly which repos to scan first.

Layer 2 (this ADR): `gitlab/artifact_discovery.py` asks GitLab
"which repo produces `<group>:<artifactId>`?" via two strategies:
Search API (Elasticsearch, one round trip) → group enumeration
(N round trips, deterministic fallback). Result cached per
`(group, artifact)`. scan.py calls it for every missing SNAPSHOT
and logs the producer alongside the Layer 1 warning. **No
auto-queue** yet — discovery only.

Layer 3 (future, task #166): topological scan_group(name) that
uses the same pom analysis to build a DAG and scans producers
before consumers, maximising maven-cache reuse.

### 3. All LLM traffic goes through `build_ai_client()`

`ClaudeCliAIClient` spawns the `claude` CLI as a subprocess (allowed
gateway user-agent). `build_ai_client()` is the single factory; raw
`httpx` Messages API calls are forbidden in product code.

`AIClientClassifier` (knowledge ingestion) wraps the same client.
Result: business docs ingested before engines run, AI scan sees
project context, findings reference the actual auth filter
(`AuthenticationHandlerInterceptor`) and `paraview` inner-secret
instead of generic OWASP boilerplate.

## Consequences

### Positive

- AI findings now name real components from the project context.
- Operator sees missing SNAPSHOTs + producer repo before engine
  output, can stage scans by build order.
- Prompt cache hit rate per scan is high (one methodology per
  category, reused across all interfaces in that category).
- Skill catalog refresh is `git pull` of upstream + re-run of
  `vendor_skills.py` (Renovate-tracked).
- Tests pin behaviour for every layer (13 skill tests + 11 discovery
  tests).

### Negative

- 9.3 MB vendored under `data/skills/` (159 directories, 479 .md
  files). Docker image grows accordingly.
- Two strategies in `ArtifactDiscovery` doubles surface area —
  Search API requires GitLab EE; without it, enumeration is the
  only fallback and is `O(N projects)`.
- `claude` CLI spawn cost (~150 ms per call) vs raw HTTP. Acceptable
  given gateway constraints; can revisit if a service-account token
  becomes available.

### Operational

- `GITLAB_DISCOVERY_GROUP` env var added — set to the org-wide
  parent group (e.g. `aigs-security`) for enumeration fallback.
- `DEPENDENCY_CHECK_DATA_DIR` is now shared across scanner container
  and the NVD sync sidecar (`scripts/sync_nvd.py`) — DC scans always
  run `--noupdate`; the sidecar runs `--updateonly` on cron.
- Skill catalog upstream commit hash is pinned in
  `data/skills/manifest.json`.

## Alternatives considered

- **Inline 12 hand-written category prompts**: rejected — drift
  between scanner releases and security best-practices, no MITRE
  / NIST mapping.
- **Auto-build dependent repos inline**: rejected for Layer 1 — too
  much hidden work per scan, no observability if it fails. Deferred
  to Layer 3 with explicit operator opt-in.
- **Switch off the gateway entirely and use a personal API key**:
  rejected by the user — single source of truth for company-wide
  Anthropic billing matters more than the small UX hit of CLI spawn.
