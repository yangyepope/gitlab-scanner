#!/usr/bin/env python3
"""Refresh OWASP Dependency-Check's NVD vulnerability database.

Why this is a separate job (task #168)
--------------------------------------
DC's `--updateonly` mode pulls the latest CVEs from NIST + GHSA into
the `--data` directory, then exits. The on-disk DB is then consumed by
subsequent `dependency-check --scan ... --noupdate` invocations.

Running NVD updates inline on every scan turned out fragile — we saw
8 retries → rc=13 → engine_error when NVD's API rate-limited or had
connection drops mid-sync. Splitting it out:

  - Scans always use the local cache (`--noupdate` in dependency_check.py).
  - This script refreshes the cache on a schedule (cron / k8s CronJob).
  - Failures here are visible separately and don't block code review.

Usage
-----

  python -m scripts.sync_nvd [--data-dir PATH] [--nvd-api-key KEY]
                              [--max-retries N] [--retry-delay SECONDS]

Defaults pull values from settings (DEPENDENCY_CHECK_DATA_DIR /
DEPENDENCY_CHECK_NVD_API_KEY). Exit code 0 on success, non-zero
otherwise (suitable for cron + monitoring).

Operational integration examples
--------------------------------

  cron (host):
    0 2 * * * /usr/bin/docker compose -f /path/to/docker-compose.yml \\
             run --rm scanner python -m scripts.sync_nvd >> /var/log/nvd-sync.log 2>&1

  k8s CronJob:
    apiVersion: batch/v1
    kind: CronJob
    metadata: { name: nvd-sync }
    spec:
      schedule: "0 2 * * *"
      concurrencyPolicy: Forbid
      jobTemplate:
        spec:
          template:
            spec:
              containers:
                - name: sync
                  image: gitlab-scanner:latest
                  command: ["python", "-m", "scripts.sync_nvd"]
                  envFrom: [{secretRef: {name: gitlab-scanner-env}}]
                  volumeMounts:
                    - name: dc-data
                      mountPath: /var/cache/dependency-check
              restartPolicy: OnFailure
              volumes:
                - name: dc-data
                  persistentVolumeClaim: {claimName: dc-data}
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import shutil
import signal
import sys
import time
from pathlib import Path

from app.core.config import settings

logger = logging.getLogger(__name__)


async def sync_once(
    *,
    binary: str,
    data_dir: str,
    nvd_api_key: str | None,
    timeout: float,
) -> int:
    """Run `dependency-check --updateonly` once. Returns the rc."""
    argv = [
        binary,
        "--updateonly",
        "--data", data_dir,
        "--log", "/dev/null",
    ]
    if nvd_api_key:
        argv += ["--nvdApiKey", nvd_api_key]

    env = {
        **os.environ,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "JAVA_TOOL_OPTIONS": "-Dfile.encoding=UTF-8",
    }
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
        env=env,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=timeout,
        )
    except asyncio.TimeoutError:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        await proc.wait()
        logger.error("sync_nvd: dependency-check exceeded %.0fs", timeout)
        return 124   # timeout convention

    if proc.returncode != 0:
        stderr_text = stderr.decode("utf-8", errors="replace")[-500:]
        stdout_tail = stdout.decode("utf-8", errors="replace")[-1500:]
        logger.error(
            "sync_nvd: dependency-check failed rc=%d stderr=%s stdout(tail)=%s",
            proc.returncode, stderr_text, stdout_tail,
        )
    else:
        logger.info(
            "sync_nvd: dependency-check --updateonly OK (rc=0)",
        )
    return proc.returncode or 0


async def sync_with_retry(
    *,
    binary: str,
    data_dir: str,
    nvd_api_key: str | None,
    timeout: float,
    max_retries: int,
    retry_delay: float,
) -> int:
    """Run sync_once with exponential backoff retry on failure.

    NIST's NVD API is well-known for intermittent 50x and timeouts.
    Retries help; persistent failure (e.g. invalid API key, malformed
    data dir) won't be cured by retry — we still cap at max_retries.
    """
    for attempt in range(max_retries + 1):
        rc = await sync_once(
            binary=binary, data_dir=data_dir,
            nvd_api_key=nvd_api_key, timeout=timeout,
        )
        if rc == 0:
            return 0
        if attempt >= max_retries:
            return rc
        delay = retry_delay * (2 ** attempt)
        logger.warning(
            "sync_nvd: attempt %d/%d failed (rc=%d) — waiting %.0fs",
            attempt + 1, max_retries + 1, rc, delay,
        )
        await asyncio.sleep(delay)
    return rc


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s — %(message)s",
        datefmt="%H:%M:%S",
    )
    parser = argparse.ArgumentParser(
        description="Refresh Dependency-Check's NVD vulnerability DB.",
    )
    parser.add_argument(
        "--binary",
        default=settings.DEPENDENCY_CHECK_BINARY,
        help="Path to the dependency-check executable.",
    )
    parser.add_argument(
        "--data-dir",
        default=settings.DEPENDENCY_CHECK_DATA_DIR,
        help="DC cache directory (mounted across containers via docker volume).",
    )
    parser.add_argument(
        "--nvd-api-key",
        default=settings.DEPENDENCY_CHECK_NVD_API_KEY or "",
        help="NIST NVD API key. Without it, sync is rate-limited to 1 req / 30s "
             "(first sync ~4 hours). With a key, ~10 minutes. "
             "Get one at https://nvd.nist.gov/developers/request-an-api-key",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=3600.0,
        help="Per-attempt timeout in seconds (default 1 hour).",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=3,
        help="Number of retries after the first attempt fails.",
    )
    parser.add_argument(
        "--retry-delay",
        type=float,
        default=60.0,
        help="Base retry delay in seconds; doubled each attempt.",
    )
    args = parser.parse_args()

    if not shutil.which(args.binary) and "/" not in args.binary:
        logger.error("sync_nvd: %s not on PATH", args.binary)
        return 2
    if not args.nvd_api_key:
        logger.warning(
            "sync_nvd: no NVD API key — first sync will take 4+ hours due to "
            "NIST rate limiting. Set DEPENDENCY_CHECK_NVD_API_KEY in .env.",
        )

    Path(args.data_dir).mkdir(parents=True, exist_ok=True)

    start = time.monotonic()
    logger.info(
        "sync_nvd: starting (data_dir=%s, key=%s)",
        args.data_dir, "set" if args.nvd_api_key else "MISSING",
    )
    rc = asyncio.run(sync_with_retry(
        binary=args.binary,
        data_dir=args.data_dir,
        nvd_api_key=args.nvd_api_key or None,
        timeout=args.timeout,
        max_retries=args.max_retries,
        retry_delay=args.retry_delay,
    ))
    elapsed = time.monotonic() - start
    logger.info("sync_nvd: done in %.0fs (rc=%d)", elapsed, rc)
    return rc


if __name__ == "__main__":
    sys.exit(main())
