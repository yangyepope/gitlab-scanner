# Cross-engine corroboration + finding_groups

## Status

Accepted (2026-06-15)

Tightens ADR-0015 §13 (Cross-engine corroboration + confidence) by
locking the matching key, the execution location, and the storage shape.

## Context

ADR-0015 §13 listed five corroboration cases but used the wrong identifier
("dedup_key 一致") for cross-engine grouping. `findings.dedup_key` is
`service|engine|rule_id|file|line` — by design, two different engines
producing "the same logical vulnerability" CANNOT share a `dedup_key`,
because `engine` and `rule_id` differ. A different join key is required.

Three loose ends in §13 needed sharpening before implementation:

1. **What signature counts as "the same finding"** across engines that
   use different rule taxonomies (Semgrep `sql-injection` vs CodeQL
   `java/sql-injection` vs AI `sql-via-jdbc`)?
2. **Where in the pipeline does the join run** — in the scan path or as
   a separate worker?
3. **Where does the corroboration result land** — `finding_verdicts`
   (already exists) or a new table?

## Decision

### 1. Matching signature: STRICT (file_path + line ± 5 + CWE)

Two findings join into the same group **iff** all three hold:

- `file_path` is byte-equal (after the writer's path normalization);
- `|line_a − line_b| ≤ 5`;
- `cwe_id` is byte-equal AND non-NULL on both sides.

If `cwe_id` is NULL on either side, the finding is **its own group**
(never auto-joined). Rationale:

- Most engines (Semgrep, CodeQL, AI) tag CWE consistently for security
  findings. Trivy CVE rows don't, but their CVE-keyed cross-validation
  belongs to a different join (CVE-id match), not this one.
- `± 5` absorbs the typical "engines disagree on which line is the
  sink" off-by-N, without merging unrelated sinks 80 lines apart in
  the same file.
- The signature is **deterministic** — no LLM in the join path.
  Corroboration runs every scan; LLMs are too slow / expensive.

Looser alternatives (file+CWE only; rule-synonyms table) were
rejected: file-only over-merges multi-sink files; rule-synonyms
becomes a long-tail maintenance burden as engine rule packs evolve.

### 2. Execution location: RealScanner final step

The join runs **in-process**, as the last step of
`RealScanner.__call__` (after all engines, alongside knowledge
ingest), in its own DB transaction with `SQLAlchemyError` soft-fail.
Findings remain queryable even if the join fails.

Rejected alternative: separate worker / queue. No queue
infrastructure exists in the platform yet; introducing one for a
purely-synchronous 100ms operation would be unjustified.

### 3. Storage: new `finding_groups` table

```
finding_groups(
  id              PK
  service_name    indexed
  signature       indexed  -- "<file>:<line_bucket>:<cwe>"
  member_count    int
  cross_type      bool     -- True iff ≥1 AI engine AND ≥1 tool engine
  confidence      str      -- HIGH / MEDIUM / LOW
  evidence        JSON     -- {"engines": ["semgrep","codeql","ai_sonnet"],
                          --  "rule_ids":["sql-injection","java/sql-inj","sql-via-jdbc"]}
  created_at      datetime
  updated_at      datetime
)
```

`findings.finding_group_id` (already declared in the existing schema
as a nullable column with no FK) gets an FK to `finding_groups.id`
with `ON DELETE SET NULL`.

`finding_verdicts` is **not** used. That table's `verdict` field
encodes a true/false judgement (`true_positive` / `false_positive` /
`needs_review`) which is the wrong type for "two engines hit the
same spot". Mixing corroboration metadata into the verdict history
would (a) conflict with AI / human verdicts written later, and
(b) muddy a future query like "show me all AI verdicts on this
finding".

### 4. Confidence levels (ADR-0015 §13, formalized)

After grouping:

| Group composition | `confidence` | `cross_type` |
|---|---|---|
| ≥1 AI engine AND ≥1 tool engine | HIGH | true |
| ≥2 tool engines, no AI | HIGH | false |
| AI Sonnet + AI Opus (no tool) | MEDIUM | false |
| Single engine (member_count = 1) | LOW | false |

Engine type classification:

- `ai_*` engines (`ai_sonnet`, `ai_opus`, future AI engines) → **AI**
- Everything else (`semgrep`, `codeql`, `trivy`, `spotbugs`, …) → **tool**

This rule is encoded centrally so future AI engines (e.g. `ai_haiku`)
or future tools (e.g. `spotbugs`) drop in without code changes.

### 5. Idempotency

Re-running the join for `(service_name, sha)` is safe: all groups for
that service are recomputed from current `findings` rows. Stale
`finding_groups` for the service are deleted before insertion. This
matches the wider pipeline's "re-scan is full-rewrite" model.

## Consequences

### Pros

- Single, deterministic, fast (<100ms per service) corroboration step.
- Schema-clean: corroboration metadata never collides with AI verdicts.
- `finding_groups.evidence` is the audit trail — which engines
  contributed, in what proportion.
- Strict signature avoids merging unrelated findings; consumers can
  trust `cross_type=true` as a quality signal.

### Cons

- `±5` line window is a heuristic; rare engine pairs may straddle 6
  lines and miss a join. Acceptable since they remain as `LOW` rows
  (not lost), and human review can still see them side-by-side.
- Findings without CWE never join — Trivy CVE-only rows stay as
  singletons. Phase 2 may add a parallel CVE-keyed group table.
- Re-running per scan deletes and re-inserts groups; group IDs are
  not stable across scans. Downstream consumers should join via
  signature, not group_id, if they need cross-scan stability.

### Phase 1 scope (locked)

- Engine type classification by `ai_*` prefix only.
- No LLM in the join path.
- No CVE-keyed grouping (separate ADR if needed).
- No rule-synonym table.

## Related

- ADR-0013 — findings schema (defines `findings`, `finding_verdicts`,
  `finding_interface_links`)
- ADR-0015 §13 — the looser-language predecessor of this ADR
