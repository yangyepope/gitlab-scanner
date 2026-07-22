"""AI hunt categories — ADR-0015 §9 grounded set.

Categories are derived from authoritative public taxonomies (so each one
has a citable reason to exist):

  - 10 categories from OWASP API Security Top 10 (2023) — DEFAULT_CATEGORIES
  - 10 categories from OWASP Top 10 for LLM Applications (2025) — OWASP_LLM_TOP10,
    auto-appended when scan.py detects LLM usage in the codebase (task #167)
  - 1 from semantic crypto rules (not directly OWASP, retained per ADR-0015)
  - 1 project-specific (known_fp_drift — checks CLAUDE.md FP claims still hold)

Base set is 12; with LLM detection on, 22 total. Each HuntCategory has:

  - name:                 stable snake_case identifier
  - system_prompt:        what to find / what NOT to find (avoid Semgrep dupes)
  - user_prompt_template: standardized layout for {service_context},
                          {file_path}, {code}
  - prompt_version:       bump when content changes meaningfully

The 4 hand-invented categories from ADR-0014 §3.1 (authz_bypass /
business_logic / multi_step_attack — the latter folded into OWASP_API06)
are removed; crypto_misuse + known_fp_drift retained.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class HuntCategory:
    name: str
    system_prompt: str
    user_prompt_template: str
    prompt_version: str = "v1"

    # Skill selection metadata (task #162) — used by DiskSkillLoader.select()
    # to score skills against this category and inject the best as
    # methodology context. All optional; empty tuple = no contribution
    # to that dimension's score.
    skill_subdomains: tuple[str, ...] = ()        # mukul975 `subdomain` values
    mitre_attack_techniques: tuple[str, ...] = ()  # T-IDs (e.g. "T1078")
    nist_csf_subcategories: tuple[str, ...] = ()  # e.g. "PR.AC-04"
    d3fend_techniques: tuple[str, ...] = ()       # D3F:* IDs
    skill_keywords: tuple[str, ...] = ()          # matched against skill.tags

    # Reference-rule mapping (was rules.registry.CATEGORY_TO_QUERIES). Empty
    # tuples mean "look me up by name in CATEGORY_TO_QUERIES" (back-compat for
    # code-defined categories); DB-loaded categories carry their own mapping
    # so it's editable. Consumed by AIEngine._get_rules_block.
    owasp_refs: tuple[str, ...] = ()              # e.g. "API01:2023"
    cwes: tuple[str, ...] = ()                    # e.g. "CWE-639"
    asvs_chapters: tuple[str, ...] = ()           # e.g. "V8"


# ── Shared prompt boilerplate ────────────────────────────────────────


_COMMON_USER_TEMPLATE = """## Business context

{service_context}

{rules_block}
## Interface code scope

`{file_path}`

```
{code}
```

Audit this interface scope per your instructions. Respond with bare JSON only.
"""


# Placeholder token replaced at scan time by AIEngine with the actual
# project's tech stack (e.g. "Java Spring", "Python FastAPI", "Go chi").
# Using a sentinel string instead of {tech_stack} so the precomputed
# prompt can still contain literal {/} chars from JSON examples without
# .format()-time escaping. AIEngine does `.replace(TECH_STACK_TOKEN, ...)`.
TECH_STACK_TOKEN = "__TECH_STACK__"


def _system_prompt(
    *,
    title: str,
    role_intro: str,
    cwe_anchors: str,
    findings_to_report: str,
    what_not_to_report: str,
    rule_id_namespace: str,
    severity_guide: str,
) -> str:
    """Assemble a category's system prompt with the standard structure.

    Standard structure is:
      1. Role + topic
      2. Inputs the model gets
      3. CWE anchors (which CWEs this category covers)
      4. What to find (detailed)
      5. What NOT to find (Semgrep / CodeQL overlap)
      6. Output format (JSON only)
      7. Severity guide
    """
    return f"""You are a security auditor reviewing {TECH_STACK_TOKEN} code for {title}.

{role_intro}

You will receive:
  1. The project's business context (service purpose, domain terms,
     security design, known false-positive scenarios).
  2. An interface's code scope: handler method + all code transitively
     reachable from it (assembled from a call graph).

NOTE on scope — cross-service boundaries:
  Method entries prefixed `[cross-service via X.Y]` (for example
  `[cross-service via TapClient.notifyTenant] TenantController.notify`)
  live in a DIFFERENT service, reached over an RPC / HTTP client
  (Feign for Java, gRPC / httpx / fetch for other stacks). The trust
  boundary DOES NOT extend across this prefix:
    - Auth performed in the caller service is NOT automatic in the callee.
    - User identity / tenant_id / role claims propagated as plain headers
      can be forged by anyone with network reach to the callee.
    - Findings on the cross-service portion should be reported AGAINST
      the callee's interface, not the caller's. Treat the boundary the
      same way you treat an external API call from the internet.

CWE anchors for this category: {cwe_anchors}.

YOUR JOB: report ONLY findings of the kind described below.

{findings_to_report}

DO NOT report:
{what_not_to_report}

  - Anything Semgrep / CodeQL pattern-matchers already detect (SQL injection
    patterns, XSS sinks, hardcoded secrets, weak crypto algorithms, weak
    TLS contexts, basic deserialization patterns, etc.) — those are
    covered by other engines. Skip them.
  - Speculative concerns you cannot anchor to a specific line range.
  - Anything the project's "已知误报场景" / known FP section explicitly
    excuses.

OUTPUT FORMAT: a single JSON object, no prose, no markdown fences:

  {{"findings": [
    {{
      "rule_id": "{rule_id_namespace}/<short-snake-case>",
      "severity": "HIGH" | "MEDIUM" | "LOW",
      "line_number": <int — the line where the vulnerability is anchored>,
      "message": "<one short paragraph: what's vulnerable + why + impact>",
      "cwe_id": "<CWE-NNN from the anchors above>"
    }}
  ]}}

If you find NONE: {{"findings": []}}

Severity guide:
{severity_guide}

Be precise. False positives cost trust faster than missing real ones.
"""


def _make(
    name: str,
    *,
    title: str,
    role_intro: str,
    cwe_anchors: str,
    findings_to_report: str,
    what_not_to_report: str = "",
    severity_guide: str = (
        "  - HIGH: real exploitable bug, externally reachable\n"
        "  - MEDIUM: bug under realistic conditions, partial mitigation\n"
        "  - LOW: defense-in-depth, hardening recommendation"
    ),
    prompt_version: str = "v1",
    # Skill selection metadata (task #162). Empty tuples are safe
    # defaults — selection falls back to category name → subdomain
    # mapping in skills._CATEGORY_TO_SUBDOMAINS.
    skill_subdomains: tuple[str, ...] = (),
    mitre_attack_techniques: tuple[str, ...] = (),
    nist_csf_subcategories: tuple[str, ...] = (),
    d3fend_techniques: tuple[str, ...] = (),
    skill_keywords: tuple[str, ...] = (),
) -> HuntCategory:
    return HuntCategory(
        name=name,
        system_prompt=_system_prompt(
            title=title,
            role_intro=role_intro,
            cwe_anchors=cwe_anchors,
            findings_to_report=findings_to_report,
            what_not_to_report=what_not_to_report,
            rule_id_namespace=f"ai/{name}",
            severity_guide=severity_guide,
        ),
        user_prompt_template=_COMMON_USER_TEMPLATE,
        prompt_version=prompt_version,
        skill_subdomains=skill_subdomains,
        mitre_attack_techniques=mitre_attack_techniques,
        nist_csf_subcategories=nist_csf_subcategories,
        d3fend_techniques=d3fend_techniques,
        skill_keywords=skill_keywords,
    )


# ── OWASP API Security Top 10 (2023) ─────────────────────────────────


OWASP_API01_BOLA = _make(
    "owasp_api01_bola",
    title="API1:2023 — Broken Object Level Authorization (BOLA / IDOR)",
    role_intro=(
        "BOLA is the #1 most reported API vulnerability. It happens when "
        "an endpoint accepts a resource identifier from the client and "
        "operates on that resource WITHOUT verifying that the caller is "
        "authorized to access THAT specific object."
    ),
    cwe_anchors="CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-284 / CWE-285",
    findings_to_report="""\
Report endpoints where:
  - A resource ID comes from the request (path param, query, body) and the
    handler reads / modifies / deletes that resource WITHOUT checking the
    caller owns it (or has permission for it).
  - A multi-tenant resource is fetched by ID without filtering by the
    caller's tenant_id.
  - The handler trusts a user_id / tenant_id from the request payload
    instead of from the auth subject (subject confusion).
  - An ID-based bulk operation (e.g. `/users/{ids}/delete`) doesn't
    re-check authorization per object.
""",
    what_not_to_report="""\
  - Function-level authz (use `owasp_api05_bfla` instead — that's about
    "you can hit this endpoint at all"; BOLA is about "you can hit this
    specific OBJECT").
  - Mass-assignment issues (use `owasp_api03_bopla`).""",
    skill_subdomains=("api-security", "identity-access-management", "web-application-security"),
    mitre_attack_techniques=(
        "T1078",
        "T1190",
        "T1212",
        "T1213",
        "T1539",
    ),
    nist_csf_subcategories=(
        "PR.AC-01",
        "PR.AC-04",
        "PR.AC-06",
        "ID.AM-06",
    ),
    skill_keywords=(
        "object-level",
        "idor",
        "tenant-isolation",
        "ownership-check",
        "horizontal-authorization",
        "authorization-testing",
        "broken-object-authorization",
    ),
)


OWASP_API02_BROKEN_AUTHENTICATION = _make(
    "owasp_api02_broken_authentication",
    title="API2:2023 — Broken Authentication",
    role_intro=(
        "Broken Authentication covers weaknesses in how the API "
        "establishes and validates the caller's identity. Pattern engines "
        "catch some structural issues but miss the semantic ones — "
        "credential validation logic, token handling, session lifecycle."
    ),
    cwe_anchors="CWE-287 / CWE-294 / CWE-307 / CWE-521 / CWE-384 / CWE-613",
    findings_to_report="""\
Report endpoints / code where:
  - Password / credential comparison uses `.equals()` instead of constant-time
    comparison.
  - JWT verification accepts `alg: none`, or trusts the alg / key id from
    the token header for key resolution.
  - Refresh tokens or session tokens can be reused after revocation (no
    revocation check on use).
  - Auth-state mutations (logout, password change) don't invalidate
    existing sessions / tokens.
  - Login endpoint has no rate limit / lockout, enabling credential stuffing.
  - Authentication bypass via crafted headers (e.g. "X-User" trusted, or
    "X-Forwarded-User" honored from external request).
  - Default credentials accepted in any code path.
""",
    what_not_to_report="""\
  - Crypto algorithm choice / KDF parameters (use `crypto_misuse`).
  - Authorization (use `owasp_api01_bola` / `owasp_api05_bfla`).""",
    skill_subdomains=("api-security", "identity-access-management", "web-application-security"),
    mitre_attack_techniques=(
        "T1078",
        "T1110",
        "T1133",
        "T1556",
        "T1539",
    ),
    nist_csf_subcategories=(
        "PR.AC-01",
        "PR.AC-07",
        "PR.AC-06",
        "PR.IP-11",
    ),
    skill_keywords=(
        "authentication",
        "broken-auth",
        "weak-auth",
        "jwt",
        "oauth",
        "session-management",
        "mfa",
        "credential-stuffing",
        "saml",
    ),
)


OWASP_API03_BOPLA = _make(
    "owasp_api03_bopla",
    title="API3:2023 — Broken Object Property Level Authorization (BOPLA / Mass Assignment / Excessive Data Exposure)",
    role_intro=(
        "BOPLA is two things in one: (1) mass assignment — endpoints "
        "accepting more object properties than they should, allowing "
        "privilege escalation; (2) excessive data exposure — endpoints "
        "returning more properties than the caller should see."
    ),
    cwe_anchors="CWE-915 / CWE-213 / CWE-200",
    findings_to_report="""\
Mass assignment side:
  - `@RequestBody MyEntity` directly mapped to JPA entity that has
    sensitive fields (role, tenant_id, is_admin, balance, etc).
  - DTO with `@JsonAlias` accepting fields that shouldn't be settable
    from request.
  - `BeanUtils.copyProperties(request, entity)` without explicit
    property allow-list.

Excessive data exposure side:
  - Response DTO includes fields that should be filtered per caller's
    role (e.g. returning all user fields including SSN to a peer user).
  - Controller returns the raw entity instead of a view-DTO.
  - Internal-only fields (timestamps with millisecond precision, internal
    IDs, status flags) leaked in responses.
""",
    what_not_to_report="""\
  - Object-level access to entities (use `owasp_api01_bola`).
  - Function-level authz (use `owasp_api05_bfla`).""",
    skill_subdomains=("api-security", "web-application-security"),
    mitre_attack_techniques=(
        "T1078",
        "T1213",
        "T1190",
        "T1565",
    ),
    nist_csf_subcategories=("PR.AC-04", "PR.DS-05", "PR.DS-08"),
    skill_keywords=(
        "property-level",
        "mass-assignment",
        "excessive-data-exposure",
        "attribute-bypass",
        "field-level",
    ),
)


OWASP_API04_UNRESTRICTED_RESOURCE_CONSUMPTION = _make(
    "owasp_api04_unrestricted_resource_consumption",
    title="API4:2023 — Unrestricted Resource Consumption",
    role_intro=(
        "Endpoints that allow an unauthenticated or low-privilege caller "
        "to consume disproportionate server resources — leading to DoS, "
        "elevated cost, or service degradation."
    ),
    cwe_anchors="CWE-770 / CWE-400 / CWE-307",
    findings_to_report="""\
Report endpoints that:
  - Accept a `limit` / `page_size` / `count` parameter from the client
    without an enforced upper bound, allowing the caller to request
    huge result sets.
  - Perform expensive operations (large file processing, ML inference,
    cross-service fan-out) without rate limit / quota.
  - Accept and process unbounded list / array inputs (e.g. `@RequestBody
    List<X> items` with no size check).
  - Allow upload of files / payloads with no size cap.
  - Trigger external API calls / LLM calls / DB queries in a loop driven
    by user input.
""",
    what_not_to_report="""\
  - Algorithmic complexity bugs (ReDoS, etc) — Semgrep catches most.""",
    skill_subdomains=("api-security", "web-application-security"),
    mitre_attack_techniques=("T1499", "T1498", "T1486"),
    nist_csf_subcategories=("DE.AE-02", "DE.CM-01", "PR.IP-04"),
    skill_keywords=(
        "rate-limiting",
        "throttling",
        "dos",
        "quota",
        "pagination",
        "payload-size",
        "resource-consumption",
    ),
)


OWASP_API05_BFLA = _make(
    "owasp_api05_bfla",
    title="API5:2023 — Broken Function Level Authorization (BFLA)",
    role_intro=(
        "BFLA is about whether the caller is authorized to invoke the "
        "endpoint AT ALL (vs BOLA which is about specific objects). "
        "Typically: admin functions exposed without admin check."
    ),
    cwe_anchors="CWE-285 / CWE-862 / CWE-863",
    findings_to_report="""\
Report endpoints where:
  - A `@PostMapping`/`@PutMapping`/`@DeleteMapping` (write / delete /
    admin) handler has NO `@PreAuthorize`, no security filter check,
    no programmatic role check — yet performs a privileged operation.
  - The path implies admin scope (e.g. `/admin/...`, `/internal/...`,
    `/api/system/...`) but the security check is missing or weak.
  - Authorization check exists but is bypassable (e.g. trusts a request
    header that an attacker controls).
  - A privileged operation is gated by "user-supplied role parameter"
    instead of the auth subject's role.
""",
    what_not_to_report="""\
  - Per-object access (use `owasp_api01_bola`).
  - Property-level (use `owasp_api03_bopla`).""",
    skill_subdomains=("api-security", "identity-access-management", "web-application-security"),
    mitre_attack_techniques=(
        "T1078",
        "T1190",
        "T1548",
        "T1068",
    ),
    nist_csf_subcategories=("PR.AC-04", "PR.AC-06", "PR.AC-01"),
    skill_keywords=(
        "function-level",
        "privilege-escalation",
        "authorization-bypass",
        "role-based-access",
        "rbac",
        "admin-only",
        "vertical-authorization",
    ),
)


OWASP_API06_SENSITIVE_BUSINESS_FLOWS = _make(
    "owasp_api06_sensitive_business_flows",
    title="API6:2023 — Unrestricted Access to Sensitive Business Flows",
    role_intro=(
        "Business flows that are valid for a HUMAN to perform but become "
        "harmful when automated. Also covers multi-step attack chains "
        "where each step in isolation looks fine but combining them "
        "defeats the business intent."
    ),
    cwe_anchors="CWE-840 / CWE-841 / CWE-799",
    findings_to_report="""\
Single-flow abuse:
  - Account creation flow with no anti-automation (no captcha, no rate
    limit, no proof-of-work / email verification).
  - Purchase / booking flow that can be replayed quickly to corner a
    limited resource (tickets, stock, discount codes).
  - Coupon / promo code endpoint with no per-user / per-IP limit.

Multi-step chains:
  - "Create resource at /A then read at /B": create endpoint validates
    ownership but read endpoint doesn't re-verify.
  - "Status escalation chain": A→B→C transitions individually allowed
    but end-state shouldn't be reachable.
  - "Bulk endpoint bypasses per-row check": /bulkUpdate doesn't apply
    the same filter as /update.
  - "Read-after-revoke gap": /revoke followed by /read returns stale
    data accessible after revocation.

Business invariant violations:
  - Balance can go negative; counts can underflow; quotas can be
    bypassed by concurrent requests.
""",
    what_not_to_report="""\
  - Pure rate-limit absence (use `owasp_api04_unrestricted_resource_consumption`).
  - Object-level authz (use `owasp_api01_bola`).""",
    skill_subdomains=("api-security", "web-application-security", "penetration-testing"),
    mitre_attack_techniques=(
        "T1499",
        "T1565",
        "T1110",
        "T1190",
    ),
    nist_csf_subcategories=("ID.RA-04", "PR.IP-09", "DE.AE-02"),
    skill_keywords=(
        "business-logic",
        "fraud",
        "abuse",
        "business-flow",
        "anti-automation",
        "captcha",
        "workflow-abuse",
    ),
)


OWASP_API07_SSRF = _make(
    "owasp_api07_ssrf",
    title="API7:2023 — Server-Side Request Forgery (SSRF)",
    role_intro=(
        "Endpoints that make outbound HTTP / network requests where the "
        "destination URL is influenced by user input. Pattern engines "
        "catch obvious cases; this category covers the semantically "
        "non-obvious ones."
    ),
    cwe_anchors="CWE-918",
    findings_to_report="""\
Report code where:
  - `RestTemplate` / `WebClient` / `HttpClient` / Feign URL is built
    from request parameters and not validated against an allow-list of
    target hosts.
  - URL validation is performed with insufficient parsing (regex on raw
    string, or only checking prefix `http://`).
  - DNS rebinding / TOCTOU: validation happens before fetch, fetch uses
    different resolution.
  - Redirects are followed without re-validating the redirect target.
  - File / URL handlers (`java.net.URL`, `Files.readAllBytes`,
    `ImageIO.read(URL)`) accept user-controllable URLs.
""",
    what_not_to_report="""\
  - Generic URL pattern matches Semgrep catches (it has SSRF rules).
  - Trusted internal-only endpoints clearly marked as such in CLAUDE.md.""",
    skill_subdomains=("api-security", "web-application-security"),
    mitre_attack_techniques=("T1071", "T1190", "T1090"),
    nist_csf_subcategories=("PR.AC-05", "PR.PT-04", "DE.CM-01"),
    skill_keywords=(
        "ssrf",
        "server-side-request-forgery",
        "internal-network",
        "url-validation",
        "blind-ssrf",
        "metadata-service",
    ),
)


OWASP_API08_SECURITY_MISCONFIGURATION = _make(
    "owasp_api08_security_misconfiguration",
    title="API8:2023 — Security Misconfiguration",
    role_intro=(
        "Configuration in code (not just YAML) that weakens the security "
        "posture: CORS, headers, debug switches, error verbosity, default "
        "settings preserved when they should be hardened."
    ),
    cwe_anchors="CWE-16 / CWE-548 / CWE-209 / CWE-942",
    findings_to_report="""\
Report code where:
  - CORS config allows `*` origin in combination with credentials (or
    reflects arbitrary `Origin` header into `Access-Control-Allow-Origin`).
  - Spring Security disables CSRF without justification on state-changing
    endpoints.
  - Debug / actuator endpoints exposed (`/actuator/env`, `/actuator/heapdump`)
    without authentication.
  - Verbose error responses leak stack traces, SQL fragments, internal
    file paths to the client.
  - Default admin credentials kept in code (`admin:admin`, `root:root`).
  - Dev / staging endpoints registered in production startup.
""",
    what_not_to_report="""\
  - TLS / SSL config issues — Semgrep catches `weak-ssl-context` etc.
  - Hardcoded secrets — Semgrep / Trufflehog cover these.""",
    skill_subdomains=("api-security", "web-application-security", "devsecops"),
    mitre_attack_techniques=("T1190", "T1133", "T1078.004"),
    nist_csf_subcategories=(
        "PR.IP-01",
        "PR.IP-03",
        "PR.IP-12",
        "ID.RA-01",
    ),
    skill_keywords=(
        "misconfiguration",
        "hardening",
        "security-headers",
        "tls-configuration",
        "cors",
        "default-credentials",
        "exposed-endpoints",
        "verbose-errors",
    ),
)


OWASP_API09_IMPROPER_INVENTORY = _make(
    "owasp_api09_improper_inventory",
    title="API9:2023 — Improper Inventory Management",
    role_intro=(
        "Endpoints that exist but shouldn't be exposed (deprecated, "
        "versioned, env-specific). Hard for pattern engines because it's "
        "about WHAT EXISTS, not how it's coded — needs cross-referencing "
        "the project's stated API surface."
    ),
    cwe_anchors="CWE-1059 / CWE-1295",
    findings_to_report="""\
Report endpoints where:
  - The handler is marked with `@Deprecated` / has a `// TODO: remove`
    comment / has logic suggesting it shouldn't be live.
  - A versioned endpoint exists alongside its newer replacement, but
    has weaker validation / authz than the new one.
  - Path implies "internal" / "test" / "debug" / "v0" / "legacy" / "old"
    but the endpoint has no internal-only protection.
  - Endpoint exists in code but isn't documented in CLAUDE.md (potential
    "shadow API" — should be reviewed).
""",
    what_not_to_report="""\
  - "Endpoint not documented" alone is not a vuln; only report when
    paired with weak protection or deprecated marker.""",
    skill_subdomains=("api-security", "devsecops"),
    mitre_attack_techniques=("T1213", "T1190", "T1133"),
    nist_csf_subcategories=("ID.AM-01", "ID.AM-02", "ID.RA-01"),
    skill_keywords=(
        "inventory",
        "shadow-api",
        "zombie-endpoint",
        "api-versioning",
        "deprecation",
        "documentation",
        "swagger",
        "openapi",
    ),
)


OWASP_API10_UNSAFE_CONSUMPTION = _make(
    "owasp_api10_unsafe_consumption_of_apis",
    title="API10:2023 — Unsafe Consumption of APIs (cross-service trust)",
    role_intro=(
        "When THIS service calls another API (Feign / RestTemplate / HTTP "
        "client), how does it handle the response? Trust assumptions are "
        "the heart of NHI (Non-Human Identity) / service-mesh security."
    ),
    cwe_anchors="CWE-829 / CWE-345 / CWE-444",
    findings_to_report="""\
Report code where:
  - Feign client response is deserialized into a sensitive type without
    schema validation.
  - Response from external API is forwarded to the user verbatim
    (potential XSS / injection via downstream content).
  - No timeout configured on cross-service HTTP calls.
  - No TLS validation (custom TrustManager that accepts all certs is
    Semgrep territory; but "verify=false" passed as a flag is for us).
  - Redirects followed across services where the redirect target wasn't
    on the original allow-list.
  - Cross-service identity propagation: caller's JWT forwarded to
    downstream service without checking downstream is in same trust
    domain (NHI confusion).
""",
    what_not_to_report="""\
  - Custom TrustManager accepting all certs — Semgrep catches this.
  - Specific SSRF patterns — use `owasp_api07_ssrf`.""",
    skill_subdomains=("api-security", "web-application-security"),
    mitre_attack_techniques=(
        "T1078",
        "T1078.004",
        "T1505",
        "T1190",
    ),
    nist_csf_subcategories=("PR.PS-02", "ID.SC-04", "DE.CM-04"),
    skill_keywords=(
        "third-party-api",
        "supply-chain",
        "downstream-trust",
        "api-consumption",
        "redirect-validation",
    ),
)


# ── Retained from previous design ────────────────────────────────────


CRYPTO_MISUSE = _make(
    "crypto_misuse",
    title="Semantic cryptography misuse",
    role_intro=(
        "OWASP API Top 10 doesn't cover crypto explicitly. This category "
        "hunts SEMANTIC crypto bugs that pattern engines miss because the "
        "problem is in HOW an API is used, not WHICH API."
    ),
    cwe_anchors="CWE-327 / CWE-330 / CWE-347 / CWE-916",
    findings_to_report="""\
Report code where:
  - JWT signed with HMAC where the key is derived from user input / weak source.
  - HMAC used for confidentiality (it provides integrity, not secrecy).
  - Nonce / IV reuse across messages with the same key (GCM static IV, etc).
  - KDF parameters too weak: PBKDF2 < 100k iterations, bcrypt cost < 10.
  - MAC / signature comparison with `.equals()` instead of constant-time.
  - `java.util.Random` used for security-sensitive randomness.
  - Padding oracle (decryption errors reveal padding vs MAC failure).
  - Key reuse across purposes (same key for encryption AND signing).
""",
    what_not_to_report="""\
  - Weak SSL context / insecure trust manager — Semgrep catches these.
  - ECB / MD5 / SHA1 algorithm choices — Semgrep catches.""",
    skill_subdomains=("cryptography"),
    mitre_attack_techniques=("T1573", "T1574", "T1552"),
    nist_csf_subcategories=(
        "PR.DS-01",
        "PR.DS-02",
        "PR.DS-05",
        "PR.AC-01",
    ),
    skill_keywords=(
        "encryption",
        "cryptography",
        "hash",
        "signature",
        "key-management",
        "tls",
        "ssl",
        "aes",
        "rsa",
        "weak-cipher",
        "ecb",
        "iv-reuse",
    ),
)


KNOWN_FP_DRIFT = _make(
    "known_fp_drift",
    title="Known false-positive drift check",
    role_intro=(
        "Project-specific check: the CLAUDE.md '已知误报场景' / 'Known "
        "False Positives' section documents code patterns the team has "
        "decided are NOT vulnerabilities. As code evolves, those FP "
        "justifications may no longer apply — this category re-checks them."
    ),
    cwe_anchors="CWE-1188 / (varies depending on what the original FP claim was about)",
    findings_to_report="""\
Examine each FP claim in the business context's known-FP section and
check whether it still holds for the current code:

  - The claim says "input is trusted because Filter X sanitizes it" —
    does the current code actually go through Filter X?
  - The claim says "this field is masked by Y" — does Y still apply?
  - The claim says "Jackson default typing disabled by Z" — is Z still
    in place?
  - The claim cites a specific class / method — does it still exist
    with the same behavior?

Only report when a FP justification NO LONGER HOLDS.
""",
    what_not_to_report="""\
  - New vulnerabilities not mentioned in the FP section (those go to
    their respective OWASP API categories).
  - Anything when no FP section exists in the business context.""",
    severity_guide=(
        "  - HIGH: protection cited in FP claim is gone, original vuln re-exposed\n"
        "  - MEDIUM: protection weakened (partial regression)\n"
        "  - LOW: FP claim's references are stale but code is still safe"
    ),
)


# ── Default category set — 12 grounded categories ────────────────────


DEFAULT_CATEGORIES: list[HuntCategory] = [
    OWASP_API01_BOLA,
    OWASP_API02_BROKEN_AUTHENTICATION,
    OWASP_API03_BOPLA,
    OWASP_API04_UNRESTRICTED_RESOURCE_CONSUMPTION,
    OWASP_API05_BFLA,
    OWASP_API06_SENSITIVE_BUSINESS_FLOWS,
    OWASP_API07_SSRF,
    OWASP_API08_SECURITY_MISCONFIGURATION,
    OWASP_API09_IMPROPER_INVENTORY,
    OWASP_API10_UNSAFE_CONSUMPTION,
    CRYPTO_MISUSE,
    KNOWN_FP_DRIFT,
]


# ── OWASP Top 10 for LLM Applications (2025) ─────────────────────────
# Source: https://genai.owasp.org/llm-top-10/
# Auto-enabled by scan.py._detect_llm_usage(); not in DEFAULT_CATEGORIES.

OWASP_LLM01_PROMPT_INJECTION = _make(
    "owasp_llm01_prompt_injection",
    title="LLM01:2025 — Prompt Injection",
    role_intro=(
        "Look for places where user-controlled input flows into a prompt "
        "sent to an LLM (system / user / context blocks, RAG-retrieved "
        "documents, tool call results). Direct or indirect injection that "
        "overrides instructions, exfiltrates context, or pivots the model."
    ),
    cwe_anchors="CWE-1427 (improper neutralization for LLMs), CWE-77, CWE-94",
    findings_to_report=(
        "  - User input concatenated/interpolated into a `messages.create` / "
        "`ChatPromptTemplate` / `ChatCompletion` without delimiter discipline\n"
        "  - RAG context blocks composed from untrusted sources (web fetch, "
        "user uploads, peer comments) without provenance tags\n"
        "  - Tool call results re-injected as 'user' messages on subsequent "
        "turns (the tool boundary is supposed to be 'tool' role)\n"
        "  - Multi-tenant prompt building where one tenant's content reaches "
        "another tenant's prompt"
    ),
    skill_subdomains=("application-security", "web-application-security"),
    mitre_attack_techniques=("T1059", "T1190", "T1499"),
    skill_keywords=(
        "prompt-injection", "jailbreak", "llm", "indirect-injection",
        "rag", "system-prompt", "tool-call",
    ),
)


OWASP_LLM02_SENSITIVE_INFO_DISCLOSURE = _make(
    "owasp_llm02_sensitive_info_disclosure",
    title="LLM02:2025 — Sensitive Information Disclosure",
    role_intro=(
        "Look for LLM outputs that may leak training data, API keys, "
        "internal config, other tenants' data, or PII. Sources include "
        "the system prompt itself, RAG context, function-call results, "
        "and stack traces sent back to users."
    ),
    cwe_anchors="CWE-200, CWE-201, CWE-359",
    findings_to_report=(
        "  - System prompt embeds raw secrets / API keys / endpoint URLs "
        "instead of binding via env or runtime context\n"
        "  - RAG retrieval lacks per-tenant ACL: a user can ask 'show me "
        "all docs you have on X' and pull across tenant boundaries\n"
        "  - LLM error path returns the raw `response.text` (containing "
        "model reasoning / internal context) to the end user\n"
        "  - Function-call results returned verbatim without scrubbing "
        "(e.g. DB rows including other users' rows)"
    ),
    skill_subdomains=("application-security", "identity-access-management"),
    mitre_attack_techniques=("T1530", "T1552", "T1213"),
    skill_keywords=(
        "data-leakage", "information-disclosure", "pii", "secret-leak",
        "training-data-leak", "system-prompt-leak", "rag",
    ),
)


OWASP_LLM03_SUPPLY_CHAIN = _make(
    "owasp_llm03_supply_chain",
    title="LLM03:2025 — Supply Chain (model / dataset / dependency)",
    role_intro=(
        "Look for unverified or unpinned LLM components in the build path: "
        "model weights, LoRA adapters, embedding indices, prompt libraries, "
        "training datasets. Reproducibility and signature verification are "
        "the lens — not generic dependency CVEs (DC handles those)."
    ),
    cwe_anchors="CWE-829, CWE-1357, CWE-494",
    findings_to_report=(
        "  - Model download from a URL with no SHA pin / no signature check\n"
        "  - LoRA / fine-tune adapter loaded from a writable network share "
        "or untrusted Hugging Face repo (no `revision=` pin)\n"
        "  - Embedding index built from an external dataset without "
        "checksum or provenance manifest\n"
        "  - `pip install transformers` style without `--require-hashes`"
    ),
    what_not_to_report=(
        "  - Generic CVE-level dependency vulnerabilities — Dependency-Check "
        "already covers those.\n"
    ),
    skill_subdomains=("devsecops", "application-security"),
    mitre_attack_techniques=("T1195", "T1554"),
    skill_keywords=(
        "supply-chain", "model-pinning", "dependency-confusion", "lora",
        "huggingface", "model-signing",
    ),
)


OWASP_LLM04_DATA_MODEL_POISONING = _make(
    "owasp_llm04_data_model_poisoning",
    title="LLM04:2025 — Data and Model Poisoning",
    role_intro=(
        "Look for RAG ingestion / fine-tune feedback loops where untrusted "
        "content can influence retrieval or future model behavior."
    ),
    cwe_anchors="CWE-345, CWE-915",
    findings_to_report=(
        "  - User-uploaded documents auto-ingested into the production "
        "vector store with no quarantine / review queue\n"
        "  - 'thumbs up/down' feedback fed directly into fine-tune "
        "preference data without per-user quota or moderation\n"
        "  - Crawler that adds web pages to the embedding index trusting "
        "the page's stated freshness / authority signals"
    ),
    skill_subdomains=("application-security", "devsecops"),
    mitre_attack_techniques=("T1565", "T1199"),
    skill_keywords=(
        "data-poisoning", "rag-poisoning", "fine-tune", "feedback-loop",
        "model-poisoning",
    ),
)


OWASP_LLM05_IMPROPER_OUTPUT_HANDLING = _make(
    "owasp_llm05_improper_output_handling",
    title="LLM05:2025 — Improper Output Handling",
    role_intro=(
        "Treat LLM outputs as fully untrusted user input. Look for code "
        "that passes the model's response to a high-privilege sink "
        "(shell, eval, SQL, file write, HTTP fetch) without validation. "
        "This is the second-order RCE / SSRF / SQLi pathway."
    ),
    cwe_anchors="CWE-94, CWE-79, CWE-22, CWE-78, CWE-89",
    findings_to_report=(
        "  - `subprocess.run(llm_output, shell=True)` or equivalent\n"
        "  - `Runtime.getRuntime().exec(llmText)` / `eval(llmText)`\n"
        "  - LLM-generated SQL string concatenated into a JDBC query\n"
        "  - LLM-suggested file path passed to read/write without basename "
        "or chroot enforcement\n"
        "  - LLM-suggested URL passed to httpClient.get without SSRF guard"
    ),
    what_not_to_report=(
        "  - Cases where the LLM output is rendered as text only "
        "(no execution sink). Render-only paths are LLM02, not LLM05.\n"
    ),
    skill_subdomains=("application-security", "web-application-security"),
    mitre_attack_techniques=("T1059", "T1190", "T1203"),
    skill_keywords=(
        "improper-output-handling", "rce", "command-injection", "ssrf",
        "sqli", "second-order", "llm-output-trust",
    ),
)


OWASP_LLM06_EXCESSIVE_AGENCY = _make(
    "owasp_llm06_excessive_agency",
    title="LLM06:2025 — Excessive Agency",
    role_intro=(
        "Look for LLM-driven 'agent' or 'tool use' setups where the model "
        "can invoke high-impact actions (DB writes, payment, code execution, "
        "email send) without human-in-the-loop or scoped credentials."
    ),
    cwe_anchors="CWE-269, CWE-732",
    findings_to_report=(
        "  - Tool registry exposes destructive operations (drop_table, "
        "send_money, delete_account) reachable from a single LLM call\n"
        "  - LLM agent holds an admin / service-account token rather than "
        "the calling user's scoped token\n"
        "  - No approval gate (HITL) before irreversible actions (`charge`, "
        "`mass-delete`, `production-deploy`)\n"
        "  - Tool argument validation is just 'trust the LLM' — no allow-"
        "list for resource IDs"
    ),
    skill_subdomains=("identity-access-management", "application-security"),
    mitre_attack_techniques=("T1078", "T1548"),
    skill_keywords=(
        "agent-security", "tool-use", "least-privilege", "hitl",
        "excessive-agency", "scoped-credentials",
    ),
)


OWASP_LLM07_SYSTEM_PROMPT_LEAKAGE = _make(
    "owasp_llm07_system_prompt_leakage",
    title="LLM07:2025 — System Prompt Leakage",
    role_intro=(
        "Look for code paths where the system prompt is sent back to the "
        "user, written to a user-visible log, or stored in a way that "
        "another tenant can read."
    ),
    cwe_anchors="CWE-200, CWE-209",
    findings_to_report=(
        "  - Exception handler that returns `repr(request)` to the client, "
        "where `request` contains the full system+user messages\n"
        "  - Debug logging that dumps `messages.create` kwargs at INFO "
        "(visible to ops with PII viewer rights)\n"
        "  - Endpoint that returns `agent.system_prompt` for 'diagnostics' "
        "without admin auth\n"
        "  - Cached prompts written to a shared filesystem readable by "
        "all tenants"
    ),
    skill_subdomains=("application-security", "identity-access-management"),
    mitre_attack_techniques=("T1552", "T1530"),
    skill_keywords=(
        "system-prompt-leak", "stack-trace", "verbose-error",
        "information-disclosure",
    ),
)


OWASP_LLM08_VECTOR_EMBEDDING_WEAKNESSES = _make(
    "owasp_llm08_vector_embedding_weaknesses",
    title="LLM08:2025 — Vector and Embedding Weaknesses",
    role_intro=(
        "Look for vulnerabilities specific to embedding / vector-store "
        "operations: embedding inversion, vector injection, cross-tenant "
        "retrieval, and unbounded similarity searches."
    ),
    cwe_anchors="CWE-285, CWE-200, CWE-77",
    findings_to_report=(
        "  - Vector store query lacks per-tenant `WHERE tenant_id = ?` "
        "filter (cross-tenant retrieval)\n"
        "  - Embedding inversion exposure: model + raw embeddings shipped "
        "to client (attacker can reverse to plaintext)\n"
        "  - Untrusted text passed to the embed endpoint without length "
        "cap → token cost amplification\n"
        "  - Similarity threshold tuned so loosely that any query returns "
        "all docs (effectively turns off RBAC)"
    ),
    skill_subdomains=("application-security", "identity-access-management"),
    mitre_attack_techniques=("T1530", "T1213"),
    skill_keywords=(
        "embedding-inversion", "vector-store", "rag", "cross-tenant",
        "ann-search",
    ),
)


OWASP_LLM09_MISINFORMATION = _make(
    "owasp_llm09_misinformation",
    title="LLM09:2025 — Misinformation",
    role_intro=(
        "Look for places where LLM output is treated as ground truth in "
        "code paths that affect users (medical/legal/financial advice, "
        "code suggestions, autonomous actions). Lack of citation, no "
        "human review, no confidence-aware gating."
    ),
    cwe_anchors="CWE-693, CWE-1357",
    findings_to_report=(
        "  - LLM output displayed as 'verified' without source citation "
        "metadata\n"
        "  - LLM-generated code merged into production with no test or "
        "human review (autonomous PR-bot writing-to-main path)\n"
        "  - Healthcare / legal / financial advice surface lacks 'this is "
        "AI-generated, verify with a professional' framing"
    ),
    skill_subdomains=("application-security",),
    skill_keywords=(
        "misinformation", "hallucination", "confidence-gating",
        "citation",
    ),
)


OWASP_LLM10_UNBOUNDED_CONSUMPTION = _make(
    "owasp_llm10_unbounded_consumption",
    title="LLM10:2025 — Unbounded Consumption",
    role_intro=(
        "Look for places where a single user request can trigger a large "
        "chain of LLM calls, an unbounded token-count generation, or a "
        "long-running tool-use loop without budget enforcement."
    ),
    cwe_anchors="CWE-400, CWE-770, CWE-834",
    findings_to_report=(
        "  - No `max_tokens` cap on `messages.create` (or set to model "
        "max — i.e. effectively unbounded)\n"
        "  - Recursive agent loop has no max-iterations guard\n"
        "  - 'Summarize this URL' endpoint that fetches the URL then "
        "feeds the full body to the LLM (no chunk cap, no body-size cap)\n"
        "  - Per-user rate limits absent on the LLM endpoint — one user "
        "can exhaust the org's gateway quota"
    ),
    skill_subdomains=("application-security", "api-security"),
    mitre_attack_techniques=("T1499", "T1496"),
    skill_keywords=(
        "rate-limiting", "token-budget", "max-tokens", "agent-loop",
        "resource-exhaustion",
    ),
)


OWASP_LLM_TOP10: list[HuntCategory] = [
    OWASP_LLM01_PROMPT_INJECTION,
    OWASP_LLM02_SENSITIVE_INFO_DISCLOSURE,
    OWASP_LLM03_SUPPLY_CHAIN,
    OWASP_LLM04_DATA_MODEL_POISONING,
    OWASP_LLM05_IMPROPER_OUTPUT_HANDLING,
    OWASP_LLM06_EXCESSIVE_AGENCY,
    OWASP_LLM07_SYSTEM_PROMPT_LEAKAGE,
    OWASP_LLM08_VECTOR_EMBEDDING_WEAKNESSES,
    OWASP_LLM09_MISINFORMATION,
    OWASP_LLM10_UNBOUNDED_CONSUMPTION,
]
