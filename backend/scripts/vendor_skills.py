"""Vendor a curated subset of skills from
mukul975/Anthropic-Cybersecurity-Skills into backend/data/skills/.

Why vendor (not git submodule):
  - Reproducible scans:committed snapshot, no fetch at runtime
  - Offline-friendly:scanner container doesn't need internet
  - We control trim:only SAST-relevant subdomains (avoid 754 skills bloating context)

Usage:
  python -m scripts.vendor_skills [--upstream PATH] [--destination PATH]

Default upstream is `/tmp/mukul975-skills`(clone with
`git clone https://github.com/mukul975/Anthropic-Cybersecurity-Skills`).
Default destination is `backend/data/skills/`.

What gets copied per skill:
  - SKILL.md(the main entry — frontmatter + workflow)
  - references/*(supporting docs the SKILL.md links to)
  - assets/*(templates / examples)
  - scripts/*(if any — included for completeness, scanner won't execute)

Each vendored skill keeps its directory name from upstream. A
manifest.json at the destination root records:
  - upstream commit SHA at vendor time
  - vendor date
  - subdomain filter list
  - list of vendored skill names

Re-running this script with a fresh upstream clone safely overwrites
the destination — out-of-set skills get pruned, new ones added.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path


# Subdomains relevant to SAST / API / web app / identity / crypto scope.
# Excludes operational-security domains (SOC, threat hunting, IR, etc.)
# which produce zero hits during code review.
SAST_RELEVANT_SUBDOMAINS = frozenset({
    "api-security",
    "web-application-security",
    "identity-access-management",
    "application-security",
    "devsecops",
    "cryptography",
    "penetration-testing",
})


logger = logging.getLogger(__name__)


def parse_frontmatter(skill_md: Path) -> dict | None:
    """Read a SKILL.md, return its YAML frontmatter as a dict.
    Returns None if no frontmatter present or malformed."""
    try:
        text = skill_md.read_text(encoding="utf-8")
    except OSError:
        return None
    if not text.startswith("---"):
        return None
    end_marker = text.find("\n---", 4)
    if end_marker < 0:
        return None
    fm_text = text[4:end_marker].strip()
    return _parse_simple_yaml(fm_text)


def _parse_simple_yaml(text: str) -> dict:
    """Tiny YAML parser — handles the subset mukul975 frontmatter uses:
    `key: value` and `key:\\n  - item\\n  - item`. NOT a general YAML parser;
    avoids the PyYAML dependency."""
    result: dict = {}
    current_key: str | None = None
    current_list: list | None = None
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        # List item under current key
        m = re.match(r"^\s+-\s+(.+)$", raw_line)
        if m and current_list is not None:
            current_list.append(m.group(1).strip().strip("'\""))
            continue
        # New key
        if ":" in raw_line and not raw_line.startswith(" "):
            key, _, value = raw_line.partition(":")
            key = key.strip()
            value = value.strip()
            if not value:
                current_list = []
                result[key] = current_list
                current_key = key
            else:
                result[key] = value.strip("'\"")
                current_list = None
                current_key = key
    return result


def collect_relevant_skills(upstream: Path) -> list[tuple[Path, dict]]:
    """Walk upstream/skills/, return list of (skill_dir, frontmatter)
    for those whose subdomain is in SAST_RELEVANT_SUBDOMAINS."""
    skills_root = upstream / "skills"
    if not skills_root.is_dir():
        raise FileNotFoundError(
            f"No skills/ directory under {upstream}. "
            "Did you clone mukul975/Anthropic-Cybersecurity-Skills?"
        )

    selected: list[tuple[Path, dict]] = []
    for skill_dir in sorted(skills_root.iterdir()):
        if not skill_dir.is_dir():
            continue
        skill_md = skill_dir / "SKILL.md"
        if not skill_md.is_file():
            continue
        fm = parse_frontmatter(skill_md)
        if fm is None:
            logger.warning("skill %s: no parsable frontmatter — skipping",
                           skill_dir.name)
            continue
        if fm.get("subdomain") not in SAST_RELEVANT_SUBDOMAINS:
            continue
        selected.append((skill_dir, fm))
    return selected


def vendor(
    upstream: Path, destination: Path, *,
    upstream_commit: str | None = None,
) -> dict:
    """Wipe and re-populate `destination` with the curated subset.

    Returns a manifest dict that's also written to
    `destination/manifest.json`."""
    selected = collect_relevant_skills(upstream)
    if not selected:
        raise RuntimeError("No skills matched the SAST filter — aborting "
                           "rather than wipe destination.")

    # Clean slate so out-of-set skills get pruned on re-vendor
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True)

    # Copy LICENSE first (we need to attribute Apache 2.0)
    upstream_license = upstream / "LICENSE"
    if upstream_license.is_file():
        shutil.copy2(upstream_license, destination / "UPSTREAM-LICENSE")

    by_subdomain: dict[str, int] = {}
    skill_names = []
    for skill_dir, fm in selected:
        dest_dir = destination / skill_dir.name
        shutil.copytree(skill_dir, dest_dir)
        skill_names.append(skill_dir.name)
        sub = fm.get("subdomain", "unknown")
        by_subdomain[sub] = by_subdomain.get(sub, 0) + 1

    manifest = {
        "upstream_repo": "mukul975/Anthropic-Cybersecurity-Skills",
        "upstream_license": "Apache-2.0",
        "upstream_commit": upstream_commit or "unknown",
        "vendored_at": date.today().isoformat(),
        "filter_subdomains": sorted(SAST_RELEVANT_SUBDOMAINS),
        "skill_count": len(selected),
        "by_subdomain": dict(sorted(by_subdomain.items())),
        "skills": sorted(skill_names),
    }
    (destination / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return manifest


def _resolve_upstream_commit(upstream: Path) -> str | None:
    """Try to read the git HEAD if upstream is a git checkout."""
    try:
        out = subprocess.check_output(
            ["git", "-C", str(upstream), "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        return None
    return out.decode().strip()


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s — %(message)s",
        datefmt="%H:%M:%S",
    )
    parser = argparse.ArgumentParser(
        description="Vendor SAST-relevant skills from "
                    "mukul975/Anthropic-Cybersecurity-Skills.",
    )
    parser.add_argument(
        "--upstream", type=Path,
        default=Path("/tmp/mukul975-skills"),
        help="Local clone of the upstream skills repo "
             "(default: /tmp/mukul975-skills)",
    )
    parser.add_argument(
        "--destination", type=Path,
        default=Path(__file__).parent.parent / "data" / "skills",
        help="Where to vendor the curated skills "
             "(default: backend/data/skills/)",
    )
    args = parser.parse_args()

    upstream = args.upstream.resolve()
    destination = args.destination.resolve()
    commit = _resolve_upstream_commit(upstream)

    logger.info("upstream:    %s (commit=%s)", upstream, commit or "?")
    logger.info("destination: %s", destination)

    manifest = vendor(upstream, destination, upstream_commit=commit)

    logger.info("vendored %d skills", manifest["skill_count"])
    for sub, n in manifest["by_subdomain"].items():
        logger.info("  %-30s %d", sub, n)
    logger.info("manifest written to %s/manifest.json", destination)
    return 0


if __name__ == "__main__":
    sys.exit(main())
