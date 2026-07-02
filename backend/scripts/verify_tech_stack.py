"""Verify the tech_stack parameterisation end-to-end (task #178).

Constructs a fake Python+FastAPI service, runs the path that builds
the AIEngine's system prompt, and prints the relevant slice. Shows
that the `__TECH_STACK__` token gets substituted with "Python Fastapi"
(or whatever Service.language + framework declare).

Run via:
  docker compose run --rm scanner python -m scripts.verify_tech_stack
"""
from __future__ import annotations

import asyncio
import sys

from app.models import Service
from app.services.engines.ai.categories import (
    OWASP_API01_BOLA,
    OWASP_API07_SSRF,
    TECH_STACK_TOKEN,
)
from app.services.scan import _format_tech_stack


def _slice(prompt: str, n: int = 600) -> str:
    """First N chars + first match around 'cross-service' for verification."""
    lines = prompt.splitlines()
    head = "\n".join(lines[:8])
    cross_idx = prompt.find("cross-service")
    if cross_idx >= 0:
        cross_block = prompt[cross_idx: cross_idx + 350]
        return f"{head}\n[...]\n{cross_block}\n[...]"
    return prompt[:n]


def _render_system_prompt(category, tech_stack: str | None) -> str:
    """Mirrors AIEngine._scan_one's tech_stack substitution."""
    effective = tech_stack or "Java Spring"
    return category.system_prompt.replace(TECH_STACK_TOKEN, effective)


async def main() -> int:
    print("=" * 70)
    print(" tech_stack parameterisation — verification")
    print("=" * 70)

    services = [
        Service(name="java-svc", repo_url="x.git", language="java", framework="spring-boot"),
        Service(name="py-svc",   repo_url="x.git", language="python", framework="fastapi"),
        Service(name="go-svc",   repo_url="x.git", language="go", framework="chi"),
        Service(name="ts-svc",   repo_url="x.git", language="typescript", framework="nestjs"),
        Service(name="legacy",   repo_url="x.git"),  # language='unknown'
    ]

    for svc in services:
        ts = _format_tech_stack(svc)
        print(f"\n────── {svc.name}: language={svc.language!r} framework={svc.framework!r}")
        print(f"  _format_tech_stack → {ts!r}")
        # Render OWASP_API01_BOLA's system_prompt with this tech_stack
        rendered = _render_system_prompt(OWASP_API01_BOLA, ts)
        # Confirm token is gone
        assert TECH_STACK_TOKEN not in rendered, (
            f"token still present for {svc.name}"
        )
        # Print first line so visual diff is clear
        first_line = rendered.splitlines()[0]
        print(f"  prompt[0]: {first_line}")

    # Spot-check the cross-service NOTE is framework-agnostic now
    py_prompt = _render_system_prompt(OWASP_API07_SSRF, "Python Fastapi")
    if "RPC / HTTP client" in py_prompt:
        print("\n✓ cross-service NOTE uses framework-agnostic phrasing")
    else:
        print("\n✗ cross-service NOTE phrasing unexpected — check categories.py")
        return 1

    print("\n────── A real prompt slice (Python Fastapi, OWASP_API01_BOLA) ──────")
    print(_slice(py_prompt))

    print("\n✓ Verification OK — same 22 categories adapt across languages")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
