"""Source code provider — fetches GitLab project source at a given SHA.

See docs/adr/0009-source-code-pulling.md for the full design rationale.

Quick summary of the 12 decisions encoded here:

  1. Layout      <CACHE_DIR>/repos/<sha1(repo_url)>/<sha>/ + .ready sentinel
  2. Safety      path_in_repo validated; tar members rejected if ../ or symlink
  3. Lifecycle   .ready sentinel; orphan .tmp cleaned at startup
  4. Per-sha lock  asyncio.Lock per (repo, sha) deduplicates concurrent fetches
  5. Global cap  asyncio.Semaphore(MAX_CONCURRENT_PULLS) caps inflight pulls
  6. Method      GitLab API archive.tar.gz endpoint (no git binary needed)
  7. Wiring      Independent module — scanner gets it via dependency injection
  8. Retry       tenacity exponential backoff for 429/5xx/network; not for 4xx
  9. Cancel      .tmp suffix + atomic rename + finally cleanup
  10. Auth       PRIVATE-TOKEN header, never logged
  11. Limits     MAX_REPO_SIZE_MB hard cap, PULL_TIMEOUT_SECONDS, disk free %
  12. Observe    Structured logging, future Prometheus hooks
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import shutil
import tarfile
from pathlib import Path
from urllib.parse import quote

import httpx
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from app.core.config import settings
from app.models import ServiceChange

logger = logging.getLogger(__name__)

READY_SENTINEL = ".ready"


# ── GitLab project resolution (for admin-triggered scans) ──────────────


def _repo_url_to_path(repo_url: str) -> str | None:
    """`http://host/group/sub/proj.git` → `group/sub/proj` (namespace path).

    Returns None if the URL has no path component.
    """
    after_scheme = repo_url.split("://", 1)[-1]
    if "/" not in after_scheme:
        return None
    path = after_scheme.split("/", 1)[1].rstrip("/")
    if path.endswith(".git"):
        path = path[:-4]
    return path or None


async def resolve_project(
    repo_url: str,
    ref: str,
    *,
    gitlab_url: str | None = None,
    access_token: str | None = None,
    client: httpx.AsyncClient | None = None,
) -> tuple[int | None, str | None]:
    """Resolve `(project_id, head_sha)` for a repo via the GitLab API.

    Used by admin-triggered scans, which (unlike webhooks) have no GitLab
    payload to source the numeric project id + commit sha from. Best-effort:
    returns `(None, None)` when no token is configured or any lookup fails —
    the caller then degrades (a manual scan only works against an already-
    cached sha). Never raises.
    """
    token = access_token if access_token is not None else settings.GITLAB_ACCESS_TOKEN
    if not token:
        return None, None
    path = _repo_url_to_path(repo_url)
    if not path:
        return None, None

    base = (gitlab_url or settings.GITLAB_URL).rstrip("/")
    encoded = quote(path, safe="")
    headers = {"PRIVATE-TOKEN": token}
    owns = client is None
    c = client or httpx.AsyncClient(timeout=httpx.Timeout(15.0, connect=10.0))
    try:
        proj = await c.get(f"{base}/api/v4/projects/{encoded}", headers=headers)
        if proj.status_code != 200:
            logger.warning(
                "resolve project: %s → HTTP %d (source pull will need a cached sha)",
                path, proj.status_code,
            )
            return None, None
        project_id = proj.json().get("id")
        project_id = int(project_id) if project_id is not None else None

        head_sha: str | None = None
        commits = await c.get(
            f"{base}/api/v4/projects/{encoded}/repository/commits",
            params={"ref_name": ref, "per_page": 1}, headers=headers,
        )
        if commits.status_code == 200:
            rows = commits.json()
            if isinstance(rows, list) and rows:
                head_sha = rows[0].get("id")
        return project_id, head_sha
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        logger.warning("resolve project failed for %s: %s", path, exc)
        return None, None
    finally:
        if owns:
            await c.aclose()


# ── Exceptions ─────────────────────────────────────────────────────────


class SourceProviderError(Exception):
    """Base for SourceProvider errors."""


class AuthenticationError(SourceProviderError):
    """GitLab returned 401/403 — token is wrong or lacks permission."""


class NotFoundError(SourceProviderError):
    """GitLab returned 404 — project or SHA doesn't exist."""


class RateLimitedError(SourceProviderError):
    """GitLab returned 429 — backoff and retry."""


class RepoTooLargeError(SourceProviderError):
    """Archive exceeded MAX_REPO_SIZE_MB during streaming."""


class DiskFullError(SourceProviderError):
    """Disk free below DISK_FREE_MIN_PCT — refuse to pull."""


class PathEscapeError(SourceProviderError):
    """A tar member or path_in_repo attempts to escape the target dir."""


# ── SourceProvider ─────────────────────────────────────────────────────


class SourceProvider:
    """Fetch + cache GitLab repos at specific SHAs.

    Usage:
        provider = SourceProvider()
        path = await provider.fetch_service(service_change)
        # path is the local directory containing this service's code.
    """

    def __init__(
        self,
        *,
        cache_dir: Path | str | None = None,
        gitlab_url: str | None = None,
        access_token: str | None = None,
        max_concurrent: int | None = None,
        pull_timeout: int | None = None,
        max_repo_size_mb: int | None = None,
        disk_free_min_pct: float | None = None,
    ) -> None:
        self.cache_dir = Path(cache_dir or settings.CACHE_DIR)
        self.gitlab_url = (gitlab_url or settings.GITLAB_URL).rstrip("/")
        self.access_token = access_token if access_token is not None else settings.GITLAB_ACCESS_TOKEN
        self.max_repo_size_mb = max_repo_size_mb or settings.MAX_REPO_SIZE_MB
        self.pull_timeout = pull_timeout or settings.PULL_TIMEOUT_SECONDS
        self.disk_free_min_pct = (
            disk_free_min_pct if disk_free_min_pct is not None else settings.DISK_FREE_MIN_PCT
        )

        self._sem = asyncio.Semaphore(max_concurrent or settings.MAX_CONCURRENT_PULLS)

        # Per-(repo, sha) lock to deduplicate concurrent fetches.
        self._locks: dict[str, asyncio.Lock] = {}
        self._locks_mutex = asyncio.Lock()

        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._cleanup_orphans()

    # ── Public API ────────────────────────────────────────────────────

    async def fetch_service(self, sc: ServiceChange) -> Path:
        """Fetch the service's code directory at the event's SHA.

        Returns the local path containing JUST this service's code (already
        resolved through service.path_in_repo).
        """
        repo_root = await self.fetch_repo(
            repo_url=sc.service.repo_url,
            sha=sc.event.after_sha,
            project_id=sc.event.project_id,
        )
        return self._resolve_service_path(repo_root, sc.service.path_in_repo)

    async def fetch_repo(
        self,
        *,
        repo_url: str,
        sha: str,
        project_id: int,
    ) -> Path:
        """Fetch the entire repo at the given SHA. Returns repo root path.

        Cached by (repo_url, sha). Concurrent fetches of the same (repo, sha)
        are deduplicated — the second caller waits for the first.
        """
        sha_dir = self._sha_dir(repo_url, sha)
        ready = sha_dir / READY_SENTINEL
        if ready.exists():
            return sha_dir / "src"

        lock = await self._get_lock(self._lock_key(repo_url, sha))
        async with lock:
            # Re-check inside the lock
            if ready.exists():
                return sha_dir / "src"

            async with self._sem:
                await self._fetch_and_extract(repo_url, sha, project_id, sha_dir)

        return sha_dir / "src"

    # ── Path resolution ──────────────────────────────────────────────

    def _resolve_service_path(self, repo_root: Path, path_in_repo: str) -> Path:
        """Join repo_root with path_in_repo, validating no escape."""
        if path_in_repo in (".", "/", ""):
            return repo_root

        # Reject absolute paths and obvious escape attempts upfront.
        # Path(path_in_repo).is_absolute() catches both '/etc' and 'C:\\...'.
        if Path(path_in_repo).is_absolute():
            raise PathEscapeError(f"path_in_repo must be relative: {path_in_repo!r}")

        candidate = (repo_root / path_in_repo).resolve()
        repo_root_resolved = repo_root.resolve()
        # The candidate must be strictly within repo_root (or equal to it)
        try:
            candidate.relative_to(repo_root_resolved)
        except ValueError as exc:
            raise PathEscapeError(
                f"path_in_repo {path_in_repo!r} escapes repo root"
            ) from exc

        if not candidate.exists():
            raise NotFoundError(
                f"path_in_repo {path_in_repo!r} not present in repo"
            )
        return candidate

    # ── Internal: fetch + extract ────────────────────────────────────

    async def _fetch_and_extract(
        self,
        repo_url: str,
        sha: str,
        project_id: int,
        target: Path,
    ) -> None:
        """Download tarball + extract to `target`. Atomic via .tmp + rename.

        Cleans up tmp files on cancellation or any error.
        """
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_archive = target.parent / f"{target.name}.tar.gz.tmp"
        tmp_dir = target.parent / f"{target.name}.tmp"

        self._check_disk_free()

        try:
            await self._download_archive(project_id, sha, tmp_archive)

            tmp_dir.mkdir(parents=True, exist_ok=True)
            src_dir = tmp_dir / "src"
            src_dir.mkdir()
            self._safe_extract(tmp_archive, src_dir)

            # Atomic rename — readers see a complete dir or nothing
            if target.exists():
                shutil.rmtree(target)
            tmp_dir.rename(target)
            (target / READY_SENTINEL).touch()

            logger.info(
                "fetched repo=%s sha=%s → %s", repo_url, sha[:8], target
            )
        except asyncio.CancelledError:
            logger.info("fetch cancelled: repo=%s sha=%s", repo_url, sha[:8])
            self._cleanup_tmp(tmp_archive, tmp_dir, target)
            raise
        except Exception:
            self._cleanup_tmp(tmp_archive, tmp_dir, target)
            raise
        finally:
            # tmp_archive is no longer needed once extraction succeeds
            tmp_archive.unlink(missing_ok=True)

    def _cleanup_tmp(self, tmp_archive: Path, tmp_dir: Path, target: Path) -> None:
        tmp_archive.unlink(missing_ok=True)
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir, ignore_errors=True)
        # If extraction got partway through writing target, blow it away
        if target.exists() and not (target / READY_SENTINEL).exists():
            shutil.rmtree(target, ignore_errors=True)

    # ── Internal: HTTP download with retry ───────────────────────────

    @retry(
        retry=retry_if_exception_type(
            (RateLimitedError, httpx.NetworkError, httpx.TimeoutException)
        ),
        wait=wait_exponential(multiplier=1, min=1, max=30),
        stop=stop_after_attempt(4),
        reraise=True,
    )
    async def _download_archive(
        self,
        project_id: int,
        sha: str,
        dest: Path,
    ) -> None:
        """Stream-download GitLab project archive to `dest`. Retries on 429/5xx/network."""
        url = f"{self.gitlab_url}/api/v4/projects/{project_id}/repository/archive.tar.gz"
        params = {"sha": sha}
        headers: dict[str, str] = {}
        if self.access_token:
            headers["PRIVATE-TOKEN"] = self.access_token

        # NOTE: we never log url or token, only project_id + sha prefix
        logger.info(
            "downloading archive: project_id=%d sha=%s", project_id, sha[:8]
        )

        timeout = httpx.Timeout(self.pull_timeout, connect=10.0)
        max_bytes = self.max_repo_size_mb * 1024 * 1024

        async with httpx.AsyncClient(timeout=timeout) as client:
            async with client.stream(
                "GET", url, params=params, headers=headers
            ) as response:
                self._raise_on_http_error(response, project_id, sha)

                written = 0
                with open(dest, "wb") as f:
                    async for chunk in response.aiter_bytes():
                        written += len(chunk)
                        if written > max_bytes:
                            raise RepoTooLargeError(
                                f"archive exceeded {self.max_repo_size_mb} MB "
                                f"(project_id={project_id}, sha={sha[:8]})"
                            )
                        f.write(chunk)

    @staticmethod
    def _raise_on_http_error(
        response: httpx.Response, project_id: int, sha: str
    ) -> None:
        code = response.status_code
        if code == 401:
            raise AuthenticationError(
                "GitLab 401 — check GITLAB_ACCESS_TOKEN"
            )
        if code == 403:
            raise AuthenticationError(
                f"GitLab 403 — token lacks read_repository on project {project_id}"
            )
        if code == 404:
            raise NotFoundError(
                f"GitLab 404 — project {project_id} or sha {sha[:8]} not found"
            )
        if code == 429:
            raise RateLimitedError("GitLab 429 rate limited")
        if code >= 500:
            # raise_for_status will produce an httpx.HTTPStatusError which is
            # an httpx.NetworkError subclass family but not directly retryable;
            # tenacity catches httpx.HTTPError via NetworkError/TimeoutException
            # only — so we explicitly raise a retryable form.
            raise RateLimitedError(
                f"GitLab {code} server error — retrying"
            )
        response.raise_for_status()

    # ── Internal: tar extraction (safe against path traversal + symlinks) ──

    def _safe_extract(self, archive: Path, dest: Path) -> None:
        """Extract tar.gz to `dest`. Reject members that:
          - have absolute or ../ paths
          - are symlinks or hardlinks (defense against tar-slip)

        GitLab's archive endpoint wraps everything under a top-level dir like
        `project-name-<sha>/`. After extraction we flatten that one level so
        repo_root/src/ directly contains the project files.
        """
        dest_resolved = dest.resolve()

        safe_members: list[tarfile.TarInfo] = []
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar.getmembers():
                if member.issym() or member.islnk():
                    logger.debug("skipping link member: %s", member.name)
                    continue
                if Path(member.name).is_absolute() or ".." in Path(member.name).parts:
                    raise PathEscapeError(
                        f"tar member has unsafe path: {member.name!r}"
                    )
                target_path = (dest / member.name).resolve()
                try:
                    target_path.relative_to(dest_resolved)
                except ValueError as exc:
                    raise PathEscapeError(
                        f"tar member escapes dest: {member.name!r}"
                    ) from exc
                safe_members.append(member)

            tar.extractall(dest, members=safe_members)

        self._flatten_top_dir(dest)

    @staticmethod
    def _flatten_top_dir(dest: Path) -> None:
        """If `dest` contains exactly one subdirectory, move its contents up.

        GitLab archives wrap everything under `project-name-<sha>/`, so this
        normalizes that out — callers get repo files directly under `dest`.
        """
        children = list(dest.iterdir())
        if len(children) != 1 or not children[0].is_dir():
            return
        top = children[0]
        for item in top.iterdir():
            shutil.move(str(item), str(dest / item.name))
        top.rmdir()

    # ── Internal: disk-free + orphan cleanup ─────────────────────────

    def _check_disk_free(self) -> None:
        usage = shutil.disk_usage(self.cache_dir)
        free_pct = usage.free / usage.total * 100
        if free_pct < self.disk_free_min_pct:
            raise DiskFullError(
                f"disk free {free_pct:.1f}% below {self.disk_free_min_pct}% minimum"
            )

    def _cleanup_orphans(self) -> None:
        """At startup, remove any `<sha>.tmp` and any sha dir lacking .ready."""
        repos_dir = self.cache_dir / "repos"
        if not repos_dir.exists():
            return
        for repo_dir in repos_dir.iterdir():
            if not repo_dir.is_dir():
                continue
            for entry in repo_dir.iterdir():
                # foo.tmp residue
                if entry.name.endswith(".tmp") or entry.name.endswith(".tar.gz.tmp"):
                    logger.info("removing orphan tmp: %s", entry)
                    if entry.is_dir():
                        shutil.rmtree(entry, ignore_errors=True)
                    else:
                        entry.unlink(missing_ok=True)
                    continue
                # sha dir without .ready
                if entry.is_dir() and not (entry / READY_SENTINEL).exists():
                    logger.info("removing incomplete cache: %s", entry)
                    shutil.rmtree(entry, ignore_errors=True)

    # ── Path keying ──────────────────────────────────────────────────

    @staticmethod
    def _repo_hash(repo_url: str) -> str:
        return repo_cache_hash(repo_url)

    def _sha_dir(self, repo_url: str, sha: str) -> Path:
        return self.cache_dir / "repos" / self._repo_hash(repo_url) / sha

    def _lock_key(self, repo_url: str, sha: str) -> str:
        return f"{self._repo_hash(repo_url)}@{sha}"

    async def _get_lock(self, key: str) -> asyncio.Lock:
        async with self._locks_mutex:
            lock = self._locks.get(key)
            if lock is None:
                lock = asyncio.Lock()
                self._locks[key] = lock
            return lock


# ── Source-cache introspection / management (FEAT-012) ────────────────
# The admin API surfaces the pulled-code cache per service so operators can
# see which SHAs are cached and evict a stale one to force a fresh pull.
# Cache layout mirrors SourceProvider: <CACHE_DIR>/repos/<sha1(repo_url)>/<sha>/.


def repo_cache_hash(repo_url: str) -> str:
    """sha1(repo_url) — the per-repo cache bucket name. Single source of truth
    for the cache path keying (SourceProvider._repo_hash delegates here)."""
    return hashlib.sha1(repo_url.encode("utf-8")).hexdigest()


def _dir_size_bytes(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


def cached_shas(
    repo_url: str, *, cache_dir: str | Path | None = None, with_size: bool = True,
) -> list[dict]:
    """List cached SHAs for a repo. Each entry: sha, ready (has .ready
    sentinel), pulled_at (epoch seconds, dir mtime), size_bytes (0 when
    with_size=False). Empty list if the repo has no cache bucket yet.

    Synchronous filesystem walk — callers on the event loop should wrap in
    asyncio.to_thread."""
    base = Path(cache_dir or settings.CACHE_DIR) / "repos" / repo_cache_hash(repo_url)
    if not base.is_dir():
        return []
    out: list[dict] = []
    for entry in base.iterdir():
        if not entry.is_dir() or entry.name.endswith(".tmp"):
            continue
        try:
            mtime = entry.stat().st_mtime
        except OSError:
            mtime = 0.0
        out.append({
            "sha": entry.name,
            "ready": (entry / READY_SENTINEL).exists(),
            "pulled_at": mtime,
            "size_bytes": _dir_size_bytes(entry) if with_size else 0,
        })
    out.sort(key=lambda e: e["pulled_at"], reverse=True)
    return out


def evict_cached_sha(
    repo_url: str, sha: str, *, cache_dir: str | Path | None = None,
) -> bool:
    """Delete one cached (repo_url, sha) checkout + any .tmp residue. Returns
    True if a cache dir was removed. Synchronous — wrap in asyncio.to_thread."""
    bucket = Path(cache_dir or settings.CACHE_DIR) / "repos" / repo_cache_hash(repo_url)
    sha_dir = bucket / sha
    removed = False
    if sha_dir.is_dir():
        shutil.rmtree(sha_dir, ignore_errors=True)
        removed = True
    # sweep matching tmp residue (<sha>.tmp / <sha>.tar.gz.tmp)
    for suffix in (".tmp", ".tar.gz.tmp"):
        residue = bucket / f"{sha}{suffix}"
        if residue.exists():
            if residue.is_dir():
                shutil.rmtree(residue, ignore_errors=True)
            else:
                residue.unlink(missing_ok=True)
    return removed
