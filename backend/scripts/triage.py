"""Triage CLI — mark findings as FP / fixed / wontfix etc.

Designed for the simplest workflow:

  $ python -m scripts.triage 504 --fp --reason "single-admin model"
  $ python -m scripts.triage 504 --fp --reason "..." --by alice
  $ python -m scripts.triage 504 --fixed
  $ python -m scripts.triage 504 --reopen
  $ python -m scripts.triage list --service aam-parent --fp-only

FPs marked here flow back into AI prompts on the next scan via
build_ai_context — see app/services/knowledge/context.py.
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import sys
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import FindingRow, get_engine, get_session_factory
from app.services.findings.writer import close_finding, reopen_finding

logger = logging.getLogger(__name__)


async def _mark(args: argparse.Namespace) -> int:
    """Subcommand: triage <id> [--fp / --fixed / --wontfix / --reopen ...]."""
    factory: async_sessionmaker = get_session_factory()
    async with factory() as session:
        target = (await session.scalars(
            select(FindingRow).where(FindingRow.id == args.finding_id)
        )).first()
        if target is None:
            print(f"finding {args.finding_id} not found", file=sys.stderr)
            return 2

        if args.reopen:
            await reopen_finding(session, finding_id=args.finding_id)
            await session.commit()
            print(f"OK — finding {args.finding_id} reopened "
                  f"(was {target.closed_reason})")
            return 0

        reason = _pick_reason(args)
        if reason is None:
            print(
                "Pick exactly one of: --fp / --fixed / --wontfix / --suppressed / "
                "--duplicate / --reopen",
                file=sys.stderr,
            )
            return 2

        await close_finding(
            session,
            finding_id=args.finding_id,
            reason=reason,
            by=args.by or getpass.getuser(),
            note=args.reason,
        )
        await session.commit()
        print(
            f"OK — finding {args.finding_id} ({target.engine}/{target.rule_id}) "
            f"closed: reason={reason} by={args.by or getpass.getuser()}"
        )
        return 0


def _pick_reason(args: argparse.Namespace) -> str | None:
    flags = [
        (args.fp, "fp"),
        (args.fixed, "fixed"),
        (args.wontfix, "wontfix"),
        (args.suppressed, "suppressed"),
        (args.duplicate, "duplicate"),
    ]
    chosen = [r for flag, r in flags if flag]
    return chosen[0] if len(chosen) == 1 else None


async def _list(args: argparse.Namespace) -> int:
    """Subcommand: triage list [--service X] [--fp-only]."""
    factory: async_sessionmaker = get_session_factory()
    async with factory() as session:
        stmt = select(FindingRow)
        if args.service:
            stmt = stmt.where(FindingRow.service_name == args.service)
        if args.fp_only:
            stmt = stmt.where(
                FindingRow.status == "closed",
                FindingRow.closed_reason == "fp",
            )
        elif args.status:
            stmt = stmt.where(FindingRow.status == args.status)
        stmt = stmt.order_by(FindingRow.id.desc()).limit(args.limit or 50)
        rows: Iterable[FindingRow] = (await session.scalars(stmt)).all()
        if not rows:
            print("(no findings match)")
            return 0
        for r in rows:
            tag = (
                f"[{r.closed_reason}]" if r.status == "closed"
                else f"[{r.status}]"
            )
            print(
                f"#{r.id:>6} {tag:<14} {r.engine:<12} {r.severity:<8} "
                f"{r.service_name}::{(r.file_path or '?').split('/')[-1]}:{r.line_number or '?'}  "
                f"{r.rule_id}"
            )
        return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Triage CLI for FindingRow")
    sub = p.add_subparsers(dest="cmd", required=True)

    mark = sub.add_parser("mark", help="mark a finding closed/reopened")
    mark.add_argument("finding_id", type=int)
    g = mark.add_mutually_exclusive_group()
    g.add_argument("--fp", action="store_true", help="false positive")
    g.add_argument("--fixed", action="store_true", help="real bug, now fixed")
    g.add_argument("--wontfix", action="store_true")
    g.add_argument("--suppressed", action="store_true",
                   help="real but suppressed (low priority / accepted risk)")
    g.add_argument("--duplicate", action="store_true")
    g.add_argument("--reopen", action="store_true", help="undo a previous close")
    mark.add_argument("--reason", type=str, default=None,
                      help="free-text note; for --fp this is the most useful "
                           "info — AI reads it as suppression rationale")
    mark.add_argument("--by", type=str, default=None,
                      help="who's triaging (default: $USER)")
    mark.set_defaults(func=_mark)

    ls = sub.add_parser("list", help="list findings (default: open ones)")
    ls.add_argument("--service", type=str)
    ls.add_argument("--fp-only", action="store_true",
                    help="only finding marked as FP")
    ls.add_argument("--status", type=str, default="open",
                    choices=("open", "closed"))
    ls.add_argument("--limit", type=int, default=50)
    ls.set_defaults(func=_list)

    return p


def _shortcut_mark(argv: list[str]) -> list[str]:
    """If the user types `triage 504 --fp ...` without 'mark', insert it."""
    if not argv or argv[0] in ("mark", "list", "-h", "--help"):
        return argv
    if argv[0].isdigit():
        return ["mark", *argv]
    return argv


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    parser = build_parser()
    argv = _shortcut_mark(sys.argv[1:])
    args = parser.parse_args(argv)
    rc = asyncio.run(args.func(args))
    return rc


if __name__ == "__main__":
    sys.exit(main())
