"""OWASP ZAP engine — containerized DAST (FEAT-036).

Runs ZAP as a sibling container via docker.sock (see dast/docker.py) rather
than as an in-image binary. `zap-baseline.py` (spider + passive rules, safe)
or `zap-full-scan.py` (adds active attack rules) scans the target and writes
a JSON report to the shared work volume, which the scanner then parses.

Report shape (`-J`, traditional JSON):
  {"site": [{"@name": "http://t", "alerts": [
      {"pluginid": "40018", "name": "SQL Injection", "riskcode": "3",
       "cweid": "89", "desc": "...",
       "instances": [{"uri": "http://t/x", "method": "GET", "param": "id"}]}
  ]}]}

One FindingInput per alert *instance* (distinct URI/param) so the dedup key
(which includes file_path=URI) keeps the same alert at different URLs as
distinct findings.

Failure isolation (never raises):
  - docker/binary missing → 'skipped' (ZAP_OPTIONAL=True default)
  - Timeout               → 'timeout' (container force-removed by the runner)
  - No report + non-zero  → 'engine_error'
"""
from __future__ import annotations

import asyncio
import json
import logging
import uuid
from pathlib import Path
from typing import Awaitable, Callable

from app.core.config import settings
from app.services.engines._base import RunnerResult, ScanResult
from app.services.findings import FindingInput

from .docker import build_docker_run_argv, run_dast_container

logger = logging.getLogger(__name__)

ENGINE_NAME = "zap"

# ZAP workdir inside the container — where zap-*.py writes reports. The
# shared work volume mounts here so the scanner can read them.
_ZAP_WORKDIR = "/zap/wrk"

# riskcode → platform severity.
_RISK_MAP = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}

_DockerRunner = Callable[[list[str], float], Awaitable[RunnerResult]]


class ZapEngine:
    """Run OWASP ZAP against an authorized target URL → FindingInput rows."""

    engine_name = ENGINE_NAME

    def __init__(
        self,
        *,
        timeout_seconds: int | None = None,
        optional: bool | None = None,
        runner: _DockerRunner | None = None,
        image: str | None = None,
        mode: str | None = None,
    ) -> None:
        self._timeout = float(
            timeout_seconds if timeout_seconds is not None
            else settings.ZAP_TIMEOUT_SECONDS
        )
        self._optional = optional if optional is not None else settings.ZAP_OPTIONAL
        self._runner = runner   # None → real docker runner built per scan
        self._image = image or settings.ZAP_IMAGE
        self._mode = (mode or settings.ZAP_MODE).strip().lower()

    async def scan(
        self, target_url: str, *, service_name: str, project: str = "default", **_kw,
    ) -> ScanResult:
        run_id = uuid.uuid4().hex[:12]
        container_name = f"gls-dast-zap-{run_id}"
        report_name = f"zap-{run_id}.json"
        host_report = Path(settings.DAST_WORK_DIR) / report_name

        script = "zap-full-scan.py" if self._mode == "full" else "zap-baseline.py"
        command = [
            script,
            "-t", target_url,
            "-J", report_name,   # relative to _ZAP_WORKDIR (the shared volume)
            "-I",                # don't return failure on warnings
        ]
        argv = build_docker_run_argv(
            image=self._image,
            container_name=container_name,
            command=command,
            workdir_mount=_ZAP_WORKDIR,
        )

        runner = self._runner or (
            lambda a, t: run_dast_container(a, t, container_name=container_name)
        )

        logger.info(
            "zap scan starting: service=%s target=%s mode=%s",
            service_name, target_url, self._mode,
        )
        try:
            try:
                result = await runner(argv, self._timeout)
            except asyncio.TimeoutError:
                return ScanResult(
                    status="timeout", findings=[],
                    message=f"zap exceeded {self._timeout}s",
                )
            except FileNotFoundError:
                level = logger.warning if self._optional else logger.error
                level("docker binary not found — zap engine will be skipped")
                return ScanResult(
                    status="skipped", findings=[], message="docker not found",
                )

            if not host_report.is_file():
                if result.returncode != 0:
                    stderr_text = result.stderr.decode("utf-8", errors="replace")
                    return ScanResult(
                        status="engine_error", findings=[],
                        message=f"no report; exit {result.returncode}: "
                                f"{stderr_text[:200]}",
                    )
                return ScanResult(status="ok", findings=[])

            try:
                payload = json.loads(host_report.read_text(encoding="utf-8") or "{}")
            except (OSError, json.JSONDecodeError) as exc:
                return ScanResult(
                    status="engine_error", findings=[],
                    message=f"malformed report: {exc}",
                )
        finally:
            # Reports accumulate in the shared volume; drop ours no matter how
            # we exit (incl. timeout, where ZAP may have written a partial file).
            try:
                host_report.unlink(missing_ok=True)
            except OSError:
                pass

        findings = _parse_report(payload, service_name, project)
        logger.info(
            "zap scan done: service=%s target=%s findings=%d",
            service_name, target_url, len(findings),
        )
        return ScanResult(status="ok", findings=findings)


# ── Output parsing ───────────────────────────────────────────────────


def _parse_report(
    payload: object, service_name: str, project: str,
) -> list[FindingInput]:
    if not isinstance(payload, dict):
        return []
    out: list[FindingInput] = []
    for site in payload.get("site") or []:
        if not isinstance(site, dict):
            continue
        site_uri = site.get("@name") or ""
        for alert in site.get("alerts") or []:
            if not isinstance(alert, dict):
                continue
            try:
                out.extend(_alert_to_findings(
                    alert, site_uri, service_name, project,
                ))
            except Exception as exc:
                logger.warning("zap: skipped malformed alert: %s", exc)
    return out


def _alert_to_findings(
    alert: dict, site_uri: str, service_name: str, project: str,
) -> list[FindingInput]:
    rule_id = str(alert.get("pluginid") or alert.get("alertRef") or "unknown")
    name = alert.get("name") or alert.get("alert") or rule_id
    severity = _RISK_MAP.get(str(alert.get("riskcode", "")).strip(), "LOW")
    cwe_id = _cwe(alert.get("cweid"))

    instances = alert.get("instances") or []
    # No per-instance detail → one finding located at the site root.
    if not instances:
        return [FindingInput(
            service_name=service_name, engine=ENGINE_NAME, rule_id=rule_id,
            severity=severity, project=project, file_path=site_uri or None,
            message=name, cwe_id=cwe_id, raw_output=alert,
        )]

    out: list[FindingInput] = []
    for inst in instances:
        if not isinstance(inst, dict):
            continue
        uri = inst.get("uri") or site_uri
        param = inst.get("param")
        msg = f"{name} (param: {param})" if param else name
        out.append(FindingInput(
            service_name=service_name, engine=ENGINE_NAME, rule_id=rule_id,
            severity=severity, project=project,
            file_path=uri or None, message=msg, cwe_id=cwe_id,
            # Keep the alert + the specific instance for auditability.
            raw_output={"alert": {k: v for k, v in alert.items()
                                  if k != "instances"}, "instance": inst},
        ))
    return out


def _cwe(cweid: object) -> str | None:
    """ZAP emits cweid as a string; '-1'/'0' mean 'no CWE'."""
    s = str(cweid).strip() if cweid is not None else ""
    if not s or s in ("-1", "0"):
        return None
    return f"CWE-{s}"
