"""sqlmap engine — SQL-injection DAST (FEAT-037).

sqlmap is pure Python (pip dep, `sqlmap` on PATH) so it runs as an in-image
binary — no docker.sock (unlike ZAP). It actively probes a target for SQL
injection, so it only ever runs against a scope-authorized target (the DAST
gate decides that upstream, in run_dast_scan).

Invocation:
  sqlmap -u <url> --batch --crawl=<n> --level=<l> --risk=<r>
         --output-dir=<tmp> --results-file=<tmp>/results.csv
         --disable-coloring --flush-session

`--batch` answers all prompts with defaults (non-interactive). `--crawl`
spiders the target first so injection testing isn't limited to the single
URL. Confirmed injection points are written to the results CSV:

  Target URL,Place,Parameter,Technique(s),Note(s)
  http://t/item?id=1,GET,id,BEST,

One FindingInput per row (per confirmed injection point).

Failure isolation (never raises):
  - Binary missing → 'skipped' (SQLMAP_OPTIONAL=True default)
  - Timeout        → 'timeout'
  - No results + non-zero exit → 'engine_error'
"""
from __future__ import annotations

import asyncio
import csv
import logging
import tempfile
from pathlib import Path

from app.core.config import settings
from app.services.engines._base import ScanResult, SubprocessRunner, default_runner
from app.services.findings import FindingInput

logger = logging.getLogger(__name__)

ENGINE_NAME = "sqlmap"


class SqlmapEngine:
    """Run sqlmap against an authorized target URL → FindingInput rows."""

    engine_name = ENGINE_NAME

    def __init__(
        self,
        *,
        timeout_seconds: int | None = None,
        optional: bool | None = None,
        runner: SubprocessRunner | None = None,
        binary: str | None = None,
        crawl_depth: int | None = None,
        level: int | None = None,
        risk: int | None = None,
    ) -> None:
        self._timeout = float(
            timeout_seconds if timeout_seconds is not None
            else settings.SQLMAP_TIMEOUT_SECONDS
        )
        self._optional = optional if optional is not None else settings.SQLMAP_OPTIONAL
        self._runner = runner or default_runner
        self._binary = binary or settings.SQLMAP_BINARY
        self._crawl = crawl_depth if crawl_depth is not None else settings.SQLMAP_CRAWL_DEPTH
        self._level = level if level is not None else settings.SQLMAP_LEVEL
        self._risk = risk if risk is not None else settings.SQLMAP_RISK

    async def scan(
        self, target_url: str, *, service_name: str, project: str = "default", **_kw,
    ) -> ScanResult:
        # sqlmap only writes --results-file in crawl/multi-target mode; with
        # crawl=0 a confirmed injection is never recorded to the CSV and would
        # be silently lost (violates the no-silent-gap rule). Force >=1 so the
        # results file is always produced; warn if the operator asked for 0.
        crawl = max(1, self._crawl)
        if self._crawl < 1:
            logger.warning(
                "sqlmap: SQLMAP_CRAWL_DEPTH=%d would skip the results file; "
                "using crawl=1 so confirmed injections are recorded",
                self._crawl,
            )
        with tempfile.TemporaryDirectory(prefix="sqlmap-out-") as out_dir:
            results_file = Path(out_dir) / "results.csv"
            argv = [
                self._binary,
                "-u", target_url,
                "--batch",
                f"--crawl={crawl}",
                f"--level={self._level}",
                f"--risk={self._risk}",
                "--output-dir", str(out_dir),
                "--results-file", str(results_file),
                "--disable-coloring",
                "--flush-session",
            ]
            logger.info(
                "sqlmap scan starting: service=%s target=%s crawl=%d level=%d risk=%d",
                service_name, target_url, crawl, self._level, self._risk,
            )

            try:
                result = await self._runner(argv, self._timeout)
            except asyncio.TimeoutError:
                return ScanResult(
                    status="timeout", findings=[],
                    message=f"sqlmap exceeded {self._timeout}s",
                )
            except FileNotFoundError:
                level = logger.warning if self._optional else logger.error
                level(
                    "sqlmap binary not found at %r — engine will be skipped",
                    self._binary,
                )
                return ScanResult(
                    status="skipped", findings=[],
                    message=f"binary {self._binary!r} not found",
                )

            if not results_file.is_file():
                # sqlmap writes the results file only when it has injection
                # points to record. Missing file + non-zero exit = real error;
                # missing file + zero exit = ran clean, found nothing.
                if result.returncode != 0:
                    stderr_text = result.stderr.decode("utf-8", errors="replace")
                    logger.error(
                        "sqlmap failed: service=%s rc=%d stderr=%s",
                        service_name, result.returncode, stderr_text[:500],
                    )
                    return ScanResult(
                        status="engine_error", findings=[],
                        message=f"exit {result.returncode}: {stderr_text[:200]}",
                    )
                return ScanResult(status="ok", findings=[])

            findings = _parse_results(
                results_file.read_text(encoding="utf-8", errors="replace"),
                target_url, service_name, project,
            )
            logger.info(
                "sqlmap scan done: service=%s target=%s findings=%d",
                service_name, target_url, len(findings),
            )
            return ScanResult(status="ok", findings=findings)


# ── Output parsing ───────────────────────────────────────────────────


def _parse_results(
    csv_text: str, target_url: str, service_name: str, project: str,
) -> list[FindingInput]:
    """Map sqlmap's results CSV to FindingInput rows (one per injection point).

    Columns: Target URL, Place, Parameter, Technique(s), Note(s). Every row
    is a confirmed SQL injection → CWE-89, CRITICAL.
    """
    out: list[FindingInput] = []
    reader = csv.DictReader(csv_text.splitlines())
    for row in reader:
        try:
            # Normalize keys (sqlmap headers have exact casing but be lenient).
            r = {(k or "").strip().lower(): (v or "").strip()
                 for k, v in row.items()}
            url = r.get("target url") or target_url
            place = r.get("place") or ""
            param = r.get("parameter") or ""
            technique = r.get("technique(s)") or r.get("technique") or ""
            parts = ["SQL injection"]
            if param:
                parts.append(f"in {place or 'param'} '{param}'")
            if technique:
                parts.append(f"({technique})")
            out.append(FindingInput(
                service_name=service_name,
                engine=ENGINE_NAME,
                rule_id="sqli",
                severity="CRITICAL",
                project=project,
                file_path=url or None,
                message=" ".join(parts),
                cwe_id="CWE-89",   # SQL Injection
                raw_output=dict(row),
            ))
        except Exception as exc:
            logger.warning("sqlmap: skipped malformed result row: %s", exc)
            continue
    return out
