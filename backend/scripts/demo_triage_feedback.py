"""End-to-end demonstration of the FP-feedback loop (task #177).

Runs INSIDE the scanner container against the real PG instance.

1. Inserts 3 synthetic OPEN findings for a fake service ('demo-svc'):
   - one that mimics a single-admin BOLA finding (the kind we want to
     suppress next scan)
   - one inner-secret real finding (we keep this one open)
   - one tenantId-from-body finding (also want to suppress)
2. Marks #1 and #3 as FP via the triage CLI.
3. Calls build_ai_context('demo-svc', sha=None) and prints the
   resulting prompt. Verifies the FP rationale text shows up under
   the "Confirmed past false positives" section.
4. Cleans up so we don't leave demo rows in PG.

Run via:
  docker compose run --rm scanner python -m scripts.demo_triage_feedback
"""
from __future__ import annotations

import asyncio
import os
import sys
from datetime import datetime

from sqlalchemy import select, delete
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import (
    Base,
    FindingRow,
    ServiceKnowledgeDocRow,
    get_engine,
    get_session_factory,
)
from app.services.findings.writer import close_finding
from app.services.knowledge.context import build_ai_context


SERVICE = "demo-svc"
SHA = "demo-sha"


async def main() -> int:
    factory: async_sessionmaker = get_session_factory()

    # Ensure tables exist on whichever DB we're hitting (PG in compose,
    # SQLite in CI).
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    print("=" * 70)
    print(f"Triage feedback demo — service={SERVICE}")
    print("=" * 70)

    await _cleanup(factory)  # idempotent: drop any prior demo rows

    # Step 1: insert 3 open findings + a tiny knowledge doc so the
    # HARD CONSTRAINTS block has something to merge with.
    now = datetime.now()
    findings_data = [
        ("ai/owasp_api01_bola/tenant-from-body",
         "TenantController.java", 42,
         "POST /tenant/add accepts tenantId from request body without "
         "ownership check — caller could pass any tenantId."),
        ("ai/owasp_api02_broken_authentication/default-inner-secret",
         "TapConnectorController.java", 40,
         "Endpoint relies on common-auth inner-secret AES header; "
         "default value 'paraview' is widely published."),
        ("ai/owasp_api01_bola/no-tenant-isolation",
         "StatusQueryController.java", 25,
         "GET /distribute/status reads tenantId from request body; "
         "no caller-vs-target tenant match."),
    ]
    finding_ids: list[int] = []
    async with factory() as s:
        for rule_id, file_path, line, msg in findings_data:
            row = FindingRow(
                dedup_key=f"{SERVICE}-{rule_id}-{file_path}-{line}",
                service_name=SERVICE,
                engine="ai_sonnet",
                rule_id=rule_id,
                severity="HIGH",
                file_path=file_path,
                line_number=line,
                message=msg,
                first_seen_at=now, last_seen_at=now,
                first_seen_sha=SHA, last_seen_sha=SHA,
                status="open",
            )
            s.add(row)
            await s.flush()
            finding_ids.append(row.id)

        # Plant a SECURITY.md-style doc so HARD CONSTRAINTS block is non-empty
        s.add(ServiceKnowledgeDocRow(
            service_name=SERVICE,
            sha=SHA,
            doc_path="SECURITY.md",
            content=(
                "# Demo Service Security Context\n\n"
                "## 1. 部署模型\n\n"
                "| 维度 | 实际情况 |\n"
                "|---|---|\n"
                "| 管理员数量 | 单一 admin |\n"
                "| 终端用户 | 无 |\n\n"
                "## 2. 不在范围\n\n"
                "- 跨用户 BOLA 不适用(单 admin)\n"
            ),
            content_hash="demo",
            source="convention",
            created_at=now,
        ))
        await s.commit()

    print(f"\nStep 1 — inserted 3 open findings: ids={finding_ids}")

    # Step 2: mark #1 and #3 as FP (single-admin → BOLA inapplicable)
    async with factory() as s:
        await close_finding(
            s, finding_id=finding_ids[0], reason="fp", by="demo",
            note="single-admin mode — there is no 'other user' as attacker",
        )
        await close_finding(
            s, finding_id=finding_ids[2], reason="fp", by="demo",
            note="single-admin: tenantId is a managed resource, not an "
                 "identity. No cross-tenant attack vector exists.",
        )
        await s.commit()

    print(f"Step 2 — marked findings #{finding_ids[0]} and #{finding_ids[2]} "
          f"as FP (#{finding_ids[1]} stays OPEN — it's a real issue)")

    # Step 3: render the AI context as the scanner would for the NEXT scan
    print(f"\nStep 3 — calling build_ai_context('{SERVICE}', sha=None) ...")
    async with factory() as s:
        prompt = await build_ai_context(
            s, service_name=SERVICE, sha=None,
        )

    # Print only the HARD CONSTRAINTS section
    print("\n" + "─" * 70)
    print(" RENDERED PROMPT (HARD CONSTRAINTS section)")
    print("─" * 70)
    start = prompt.find("# HARD CONSTRAINTS")
    end = prompt.find("# Service Context", start + 1)
    if end < 0:
        end = prompt.find("## ", start + 30)
    if start >= 0:
        print(prompt[start: end if end > 0 else start + 2000])
    else:
        print("(NO HARD CONSTRAINTS BLOCK FOUND — feedback failed!)")

    # Verify the FP rationales actually made it in
    print("\n" + "─" * 70)
    print(" VERIFICATION")
    print("─" * 70)
    assert "Confirmed past false positives" in prompt, (
        "'Confirmed past false positives' section missing from prompt — "
        "_fetch_historical_fp_bullets() did not feed back"
    )
    assert "single-admin mode" in prompt, (
        "operator's closed_note 'single-admin mode — there is no...' missing"
    )
    assert "managed resource" in prompt, (
        "second FP rationale 'tenantId is a managed resource...' missing"
    )
    # And the OPEN finding's message must NOT leak into the FP section
    fp_section_start = prompt.find("Confirmed past false positives")
    next_section_start = prompt.find("\n\n", fp_section_start)
    fp_section = prompt[fp_section_start:next_section_start]
    assert "common-auth inner-secret" not in fp_section, (
        "OPEN finding (inner-secret) leaked into FP section"
    )
    print("✓ HARD CONSTRAINTS block contains 'Confirmed past false positives'")
    print("✓ Both FP rationales present in prompt")
    print("✓ OPEN finding (inner-secret) correctly NOT in FP section")

    await _cleanup(factory)
    print("\n✓ Demo OK — cleanup done")
    return 0


async def _cleanup(factory) -> None:
    async with factory() as s:
        await s.execute(
            delete(FindingRow).where(FindingRow.service_name == SERVICE)
        )
        await s.execute(
            delete(ServiceKnowledgeDocRow).where(
                ServiceKnowledgeDocRow.service_name == SERVICE
            )
        )
        await s.commit()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
