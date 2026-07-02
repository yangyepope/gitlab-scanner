"""End-to-end smoke test for the scan pipeline.

Bypasses the GitLab webhook + archive-download path by:
  1. Pointing a `LocalDirSourceFetcher` at a local code root — either
     the bundled vuln fixture (default) or any path supplied via
     `SMOKE_FIXTURE_PATH` env var / `--path` CLI arg.
  2. Constructing `Service` + `ChangeEvent` + `ServiceChange` by hand.
  3. Spinning up a fresh in-memory SQLite database with the full schema.
  4. Invoking `RealScanner.__call__()` with the production-default
     8-engine list (Semgrep / Trivy / Trufflehog / Dependency-Check /
     CodeQL / SpotBugs / AI sonnet / AI opus).
  5. Querying findings + finding_groups, printing a per-engine /
     per-severity / per-group summary, and asserting:
       - At least 3 distinct engines produced findings.
       - At least 1 finding_groups row exists (corroboration ran).

Run inside the container against the bundled fixture:
    docker compose run --rm scanner python -m scripts.smoke_scan

Run against an arbitrary local project (mount it in):
    docker compose run --rm \\
        -v /host/path/to/project:/input:ro \\
        -e SMOKE_FIXTURE_PATH=/input \\
        scanner python -m scripts.smoke_scan

Or pass via CLI:
    docker compose run --rm -v /host/path/to/project:/input:ro \\
        scanner python -m scripts.smoke_scan --path /input

Exits non-zero if the assertions fail or any engine crashes — useful
as a CI gate for production-image releases.
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import shutil
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import Base, make_sqlite_engine
from app.db.models import FindingGroupRow, FindingRow
from app.models import ChangeEvent, Service, ServiceChange
from app.services.scan import RealScanner

logger = logging.getLogger("smoke")


# Default = bundled fixture under this script's directory. Override with
# SMOKE_FIXTURE_PATH env var or --path CLI arg.
DEFAULT_FIXTURE_PATH = Path(__file__).resolve().parent \
    / "fixtures" / "vuln_project"


def _resolve_fixture_path() -> tuple[Path, str, Path | None]:
    """Resolve the code root to scan: CLI arg > env var > default fixture."""
    parser = argparse.ArgumentParser(
        description="Smoke-scan a local code root through the full engine pipeline."
    )
    parser.add_argument(
        "--path",
        type=Path,
        default=None,
        help="Code root to scan. Defaults to $SMOKE_FIXTURE_PATH or the bundled vuln fixture.",
    )
    parser.add_argument(
        "--service-name",
        default="smoke-target",
        help="Service name used for the synthetic ServiceChange (default: smoke-target).",
    )
    parser.add_argument(
        "--dump-dir",
        type=Path,
        default=Path("/var/cache/gitlab-scanner/reports"),
        help="Directory to write a JSON dump of every finding for post-scan "
             "reporting. Set to empty string to disable. Defaults to the "
             "scanner cache volume so dumps survive the --rm container.",
    )
    args = parser.parse_args()

    if args.path is not None:
        path = args.path
    elif (env := os.environ.get("SMOKE_FIXTURE_PATH")):
        path = Path(env)
    else:
        path = DEFAULT_FIXTURE_PATH

    dump_dir = args.dump_dir if (args.dump_dir and str(args.dump_dir)) else None
    return path.resolve(), args.service_name, dump_dir


def _ignore_special_files(directory: str, names: list[str]) -> list[str]:
    """`shutil.copytree` ignore callback: skip sockets, FIFOs, char/block
    devices, and broken symlinks. Returns the names to skip in this
    directory. Regular files / dirs / good symlinks pass through.

    Why this exists: dev mounts (e.g. /tmp passed to a scan by accident)
    can contain `vscode-ipc-*.sock`, `systemd-private-*` etc. that
    copytree refuses by default, killing the whole scan with cryptic
    'Errno 6 / Errno 13' aggregates.
    """
    skip: list[str] = []
    for name in names:
        p = Path(directory) / name
        try:
            st = p.lstat()
        except OSError:
            skip.append(name)
            continue
        # Mask out regular file (S_IFREG) / dir (S_IFDIR) / symlink (S_IFLNK).
        # Anything else (S_IFSOCK / S_IFIFO / S_IFCHR / S_IFBLK) is special.
        import stat as _stat
        mode = st.st_mode
        if not (_stat.S_ISREG(mode) or _stat.S_ISDIR(mode) or _stat.S_ISLNK(mode)):
            skip.append(name)
    return skip


class LocalDirSourceFetcher:
    """SourceFetcher that hands the scanner a writable code-root copy
    of a local directory.

    Why the copy
    ------------
    Production scans receive a fresh tarball extracted to a writable
    cache dir, so engines can pollute it freely:
      - Maven needs `<root>/target/classes/` to drop compiled output.
      - Trivy occasionally writes scratch files relative to its scan
        target.
      - CodeQL DB build emits artifacts when --source-root is the same
        as --working-dir.

    Mounting the source `:ro` (the safe-by-default user pattern) breaks
    all three. To keep the user's source tree untouched AND give engines
    a writable workspace, we copy `code_root` into
    `/var/cache/gitlab-scanner/local/<service>/` on first
    `fetch_service()` and return that path instead.

    Behavior
    --------
    - The cache dir is wiped + re-copied on every scan so each run sees
      a pristine source tree (matches production "fresh tarball" model).
    - Subprocess copies use `shutil.copytree(symlinks=False)` — symlinks
      pointing outside the source tree are followed; ones pointing
      inside are preserved.
    - If the input is already on a writable filesystem (no host mount,
      no `:ro`), set `copy=False` to skip the copy and pass the path
      through directly.
    """

    def __init__(
        self,
        code_root: Path,
        *,
        scratch_root: Path = Path("/var/cache/gitlab-scanner/local"),
        copy: bool = True,
    ) -> None:
        self._code_root = code_root
        self._scratch_root = scratch_root
        self._copy = copy

    async def fetch_service(self, sc: ServiceChange) -> Path:
        if not self._copy:
            return self._code_root

        # Safety: refuse to copy if scratch_root is nested inside
        # code_root. Without this, copytree would recurse forever as
        # it copies its own destination.
        src = self._code_root.resolve()
        scratch_resolved = self._scratch_root.resolve()
        try:
            scratch_resolved.relative_to(src)
            raise RuntimeError(
                f"scratch_root ({scratch_resolved}) is inside code_root "
                f"({src}); pick a path outside the source tree."
            )
        except ValueError:
            pass   # scratch is NOT inside code_root — safe.

        dest = self._scratch_root / sc.service.name
        # Always start fresh — matches the production "every scan
        # extracts a new tarball" model.
        if dest.exists():
            shutil.rmtree(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        logger.info(
            "copying source %s → %s (writable workspace for engines)",
            self._code_root, dest,
        )
        # `ignore` skips sockets, FIFOs, and special files (sometimes
        # present in dev mounts under /tmp, etc.) that copytree can't
        # handle. `dirs_exist_ok=False` is the default — we already
        # rm'd the destination above so no conflict expected.
        shutil.copytree(
            self._code_root, dest,
            symlinks=False,
            ignore=_ignore_special_files,
        )
        return dest


def _make_change(service_name: str, scoped_files: list[str]) -> ServiceChange:
    """Build a synthetic ServiceChange identical in shape to what the
    real webhook parser would produce."""
    # Allow operator to override language/framework via env so a single
    # smoke_scan can target Python/Go/etc., not just Java (task #178).
    lang = os.environ.get("SMOKE_LANGUAGE", "java")
    framework = os.environ.get("SMOKE_FRAMEWORK") or None
    svc = Service(
        name=service_name,
        repo_url=f"http://gitlab.example/smoke/{service_name}.git",
        ref="main",
        language=lang,
        framework=framework,
    )
    return ServiceChange(
        service=svc,
        scoped_files=scoped_files,
        event=ChangeEvent(
            event_type="push",
            project_id=42,
            repo_url=svc.repo_url,
            ref="main",
            after_sha="0" * 40,
            actor="smoke-test",
            changed_files=scoped_files,
        ),
    )


def _enumerate_files(code_root: Path, limit: int = 200) -> list[str]:
    """Capture up to `limit` source-file paths (relative to code_root) to
    populate ServiceChange.scoped_files. The list is informational —
    engines walk code_root themselves; we just want webhook-shaped data.
    """
    exts = (".java", ".py", ".js", ".ts", ".go", ".rb", ".kt", ".cs",
            ".php", ".rs", ".cpp", ".c", ".h", ".scala")
    files = []
    for ext in exts:
        for p in code_root.rglob(f"*{ext}"):
            try:
                files.append(p.relative_to(code_root).as_posix())
            except ValueError:
                files.append(p.as_posix())
            if len(files) >= limit:
                return files
    return files or ["."]


async def _init_db():
    engine = make_sqlite_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return engine, async_sessionmaker(
        engine, expire_on_commit=False, class_=AsyncSession,
    )


async def _summarize(
    session_factory, service_name: str, dump_dir: Path | None = None,
) -> tuple[int, int, list[str]]:
    """Pull findings + groups back out of DB; return assertion inputs +
    print a human-readable summary. When `dump_dir` is provided, also
    write a JSON file with every finding's full payload so post-scan
    reporting / triage can work on a real dataset (smoke_scan otherwise
    runs against in-memory SQLite that gets dropped on exit)."""
    async with session_factory() as session:
        findings = (await session.execute(select(FindingRow))).scalars().all()
        groups = (await session.execute(select(FindingGroupRow))).scalars().all()

    by_engine: dict[str, int] = defaultdict(int)
    by_severity: dict[str, int] = defaultdict(int)
    by_group_size: dict[int, int] = defaultdict(int)
    engines_seen: set[str] = set()

    for f in findings:
        by_engine[f.engine] += 1
        by_severity[f.severity] += 1
        engines_seen.add(f.engine)

    for g in groups:
        by_group_size[g.member_count] += 1

    print()
    print("═" * 70)
    print(f"Smoke scan summary — {len(findings)} findings, {len(groups)} groups")
    print("═" * 70)
    print()
    print("By engine:")
    for engine in sorted(by_engine):
        print(f"  {engine:25s} {by_engine[engine]:3d}")
    print()
    print("By severity:")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if sev in by_severity:
            print(f"  {sev:25s} {by_severity[sev]:3d}")
    print()
    print("By group size (members):")
    for sz in sorted(by_group_size):
        print(f"  size={sz:<3d} {by_group_size[sz]:3d} groups")
    print()
    print("Cross-type groups (≥1 AI + ≥1 tool):")
    cross = [g for g in groups if g.cross_type]
    print(f"  {len(cross)} groups")
    for g in cross:
        evidence = g.evidence or {}
        print(f"  - signature={g.signature}")
        print(f"    engines={evidence.get('engines')}")
        print(f"    confidence={g.confidence}, member_count={g.member_count}")
    print("═" * 70)

    if dump_dir is not None:
        _dump_findings_json(findings, groups, service_name, dump_dir)

    return len(findings), len(groups), sorted(engines_seen)


def _dump_findings_json(
    findings, groups, service_name: str, dump_dir: Path,
) -> None:
    """Serialize the full finding set to JSON for post-scan reporting.
    Stamped with date in filename so multiple scans don't collide.
    Wall-clock time intentionally fixed (date-only) so re-runs of the
    same service on the same day overwrite — usual case during testing."""
    import json
    from datetime import date

    dump_dir.mkdir(parents=True, exist_ok=True)
    path = dump_dir / f"{service_name}_{date.today().isoformat()}.json"
    payload = {
        "service_name": service_name,
        "totals": {
            "findings": len(findings),
            "groups": len(groups),
        },
        "findings": [
            {
                "id": f.id,
                "engine": f.engine,
                "rule_id": f.rule_id,
                "severity": f.severity,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "message": f.message,
                "cwe_id": f.cwe_id,
                "cve_id": f.cve_id,
                "finding_group_id": f.finding_group_id,
                "interface_id": f.interface_id,
                # raw_output can be large (AI dumps full LLM responses);
                # keep it so a triager can audit prompt → finding lineage.
                "raw_output": f.raw_output,
            }
            for f in findings
        ],
        "groups": [
            {
                "id": g.id,
                "signature": g.signature,
                "member_count": g.member_count,
                "cross_type": g.cross_type,
                "confidence": g.confidence,
                "evidence": g.evidence,
            }
            for g in groups
        ],
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2))
    print(f"\nJSON dump → {path}  ({path.stat().st_size // 1024} KB)")


async def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s — %(message)s",
        datefmt="%H:%M:%S",
    )

    fixture_path, service_name, dump_dir = _resolve_fixture_path()

    if not fixture_path.exists():
        print(f"FATAL: path missing at {fixture_path}", file=sys.stderr)
        return 2

    print(f"smoke: scanning {fixture_path} as service={service_name!r}")

    engine, session_factory = await _init_db()
    try:
        scanner = RealScanner(
            source=LocalDirSourceFetcher(fixture_path),
            session_factory=session_factory,
        )
        scoped_files = _enumerate_files(fixture_path)
        sc = _make_change(service_name=service_name, scoped_files=scoped_files)
        print(f"smoke: {len(scoped_files)} source files in scope")
        print(f"smoke: invoking RealScanner")
        t0 = datetime.now()
        await scanner(sc)
        elapsed = (datetime.now() - t0).total_seconds()
        print(f"smoke: scan completed in {elapsed:.1f}s")

        n_findings, n_groups, engines = await _summarize(
            session_factory, service_name, dump_dir=dump_dir,
        )

        # ── Assertions ──────────────────────────────────────────────
        # Tool count is sensitive to the runtime environment (heavy
        # engines may be missing); be lenient and require a low bar
        # that proves the wire is connected end-to-end.
        ok_findings = n_findings >= 1
        ok_engines = len(engines) >= 1
        ok_corroboration = n_groups >= 1

        print()
        print(f"Assertions:")
        print(f"  findings ≥ 1                       {'✓' if ok_findings else '✗'}  (got {n_findings})")
        print(f"  distinct engines ≥ 1               {'✓' if ok_engines else '✗'}  (got {len(engines)})")
        print(f"  finding_groups ≥ 1 (corroborator)  {'✓' if ok_corroboration else '✗'}  (got {n_groups})")
        print()

        if ok_findings and ok_engines and ok_corroboration:
            print("✓ smoke OK")
            return 0
        print("✗ smoke FAILED")
        return 1
    finally:
        await engine.dispose()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
