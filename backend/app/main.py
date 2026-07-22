"""FastAPI application factory and uvicorn entry point.

Convention follows fastapi/full-stack-fastapi-template:
  - `create_app()` factory builds the app (overridable for tests)
  - `app` module-level instance for uvicorn (`uvicorn app.main:app`)
  - `main()` function for `python -m app.main`
"""
import asyncio
import contextlib
import logging
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI

from app.api.main import api_router
from app.api.routes.health import router as health_router
from app.core.config import settings
from app.core.logging import setup_logging
from app.db.session import get_session_factory
from app.models import ServiceChange
from app.services.coordinator import ScanCoordinator, ScannerFn
from app.services.manifest import ServiceGroupManifest
from app.services.manifest_loader import load_manifest
from app.services.scan import RealScanner
from app.services.source import SourceProvider

# Configure logging at module load so application logs appear no matter how
# uvicorn loads the app (`uvicorn app.main:app` vs `python -m app.main`).
setup_logging(settings.LOG_LEVEL)

logger = logging.getLogger(__name__)


def _build_default_scanner() -> tuple[ScannerFn, "callable"]:
    """Return `(scanner_fn, invalidate)`.

    The ScannerFn constructs RealScanner on first invocation and memoizes it
    in a 1-slot box. Deferring construction lets `create_app()` run at import
    time (for `uvicorn app.main:app`) without mkdir-ing the cache directory or
    hitting the DB — production wiring only materialises on the first scan.

    `invalidate()` clears the box so the NEXT scan rebuilds RealScanner (and
    thus all engines), re-reading the `settings` singleton. This is how a
    runtime config change (via /admin/config) reaches the engines without a
    process restart — see app.services.config_store.
    """
    _real: list[RealScanner] = []   # 1-slot box to memoize

    async def lazy_scanner(sc: ServiceChange) -> None:
        if not _real:
            _real.append(RealScanner(
                source=SourceProvider(),
                session_factory=get_session_factory(),
            ))
        await _real[0](sc)

    def invalidate() -> None:
        _real.clear()

    return lazy_scanner, invalidate


@asynccontextmanager
async def _lifespan(app: FastAPI):
    """Apply DB-backed runtime config overrides onto the `settings` singleton
    BEFORE the first scan builds the scanner (FEAT-008). Best-effort: a DB
    error here (e.g. table not migrated yet) must not stop the app serving.

    Also starts the stale-run sweeper (FEAT-010) that reclaims scan_runs rows
    stuck at 'running' after a scan process died without closing them."""
    from app.services.config_store import apply_startup_overrides
    try:
        async with app.state.session_factory() as session:
            await apply_startup_overrides(session)
    except Exception:
        logger.exception(
            "startup: failed to apply runtime config overrides "
            "(continuing with env/.env values)"
        )

    # Seed the editable AI HuntCategory table from code constants (FEAT-017).
    # Idempotent per-name: makes the builtin categories visible/editable in
    # the console without clobbering operator edits. Best-effort — an empty
    # table just means the engine falls back to the code constants.
    try:
        from app.services.engines.ai.category_store import (
            seed_builtin_categories,
        )
        async with app.state.session_factory() as session:
            n = await seed_builtin_categories(session)
            await session.commit()
        if n:
            logger.info("startup: seeded %d builtin AI hunt categories", n)
    except Exception:
        logger.exception(
            "startup: failed to seed AI hunt categories "
            "(continuing — engine falls back to code constants)"
        )

    # Load operator-authored custom rules into the in-memory snapshot
    # (FEAT-021) so build_default_registry() picks them up. Best-effort:
    # an empty/missing table just means no custom rules.
    try:
        from app.services.rules import refresh_custom_rules
        async with app.state.session_factory() as session:
            m = await refresh_custom_rules(session)
        if m:
            logger.info("startup: loaded %d custom AI rules", m)
    except Exception:
        logger.exception(
            "startup: failed to load custom AI rules (continuing)"
        )

    # Multi-project (FEAT-024 M1): import the YAML manifest into the DB once
    # (under `default`), then assemble the runtime manifest FROM the DB so the
    # console can manage projects/services. Only in production (db-managed);
    # tests keep their injected manifest untouched.
    if getattr(app.state, "manifest_db_managed", False):
        try:
            from app.services.project_store import (
                build_manifest_from_db,
                import_manifest_to_db,
            )
            async with app.state.session_factory() as session:
                n = await import_manifest_to_db(session, app.state.manifest)
                await session.commit()
            if n:
                logger.info("startup: imported %d services from YAML → DB", n)
            async with app.state.session_factory() as session:
                app.state.manifest = await build_manifest_from_db(session)
            logger.info(
                "startup: manifest assembled from DB (%d services)",
                len(app.state.manifest.all_services()),
            )
        except Exception:
            logger.exception(
                "startup: DB manifest assembly failed "
                "(continuing with YAML/empty manifest)"
            )

    # Reconcile scans orphaned by a crash/restart (FIX-009): any row still
    # 'running' at boot cannot belong to this fresh process → mark it
    # 'interrupted' now (no 30-min sweeper blind window), then optionally
    # re-dispatch to resume from checkpoints.
    try:
        from app.services.scan_resume import reconcile_interrupted_runs
        async with app.state.session_factory() as session:
            interrupted = await reconcile_interrupted_runs(session)
            await session.commit()
        if interrupted and settings.SCAN_RESUME_ON_STARTUP:
            asyncio.create_task(_resume_interrupted(app, interrupted))
    except Exception:
        logger.exception("startup: interrupted-run reconciliation failed")

    # DAST runs have no heartbeat sweeper, so a boot-time sweep is their only
    # reaper for rows orphaned 'running' by a crash/restart (FIX-009). No
    # auto-resume — targets/authorization may have changed; operator re-triggers.
    try:
        from app.services.dast.runner import reconcile_interrupted_dast_runs
        async with app.state.session_factory() as session:
            await reconcile_interrupted_dast_runs(session)
            await session.commit()
    except Exception:
        logger.exception("startup: DAST interrupted-run reconciliation failed")

    sweep_task = None
    if settings.SCAN_STALE_SWEEP_ENABLED:
        sweep_task = asyncio.create_task(_sweep_loop(app))
    try:
        yield
    finally:
        if sweep_task is not None:
            sweep_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await sweep_task


async def _resume_interrupted(app: FastAPI, interrupted: list[dict]) -> None:
    """Re-dispatch scans that a crash/restart interrupted so they resume from
    their checkpoints (FIX-009). Runs as a background task so startup isn't
    blocked on GitLab resolution. Each failure is isolated + logged.

    A synthetic `manual-<ts>` sha can't be re-pulled (no real commit), so those
    are left 'interrupted' for the operator to re-trigger against a real sha."""
    from app.models import ChangeEvent, ServiceChange
    from app.services.source import resolve_project

    manifest = app.state.manifest
    coordinator = app.state.coordinator
    for run in interrupted:
        name, sha = run["service_name"], run["sha"]
        if sha.startswith("manual-"):
            logger.info(
                "startup: not resuming %s@%s (synthetic sha, can't re-pull)",
                name, sha[:12],
            )
            continue
        svc = next(
            (s for g in manifest.groups for s in g.services if s.name == name),
            None,
        )
        if svc is None:
            logger.info(
                "startup: not resuming %s (not in manifest)", name,
            )
            continue
        try:
            resolved_id, _ = await resolve_project(svc.repo_url, svc.ref)
            event = ChangeEvent(
                event_type="push",
                project_id=resolved_id if resolved_id is not None else 0,
                repo_url=svc.repo_url,
                ref=svc.ref,
                before_sha=None,
                after_sha=sha,
                changed_files=[],
                actor="resume",
            )
            sc = ServiceChange(service=svc, scoped_files=[], event=event)
            await coordinator.submit(sc)
            logger.info(
                "startup: re-dispatched interrupted scan service=%s sha=%s "
                "(resumes from checkpoints)", name, sha[:8],
            )
        except Exception:
            logger.exception(
                "startup: failed to re-dispatch interrupted scan service=%s", name,
            )


async def _sweep_loop(app: FastAPI) -> None:
    """Periodically mark heartbeat-stale running scan_runs as 'timed_out'.

    A DB error on one pass only logs — the loop survives so a transient
    outage doesn't permanently disable stale-run reclamation."""
    from app.services.scan_resume import sweep_stale_runs

    interval = settings.SCAN_STALE_SWEEP_INTERVAL_SECONDS
    timeout = settings.SCAN_HEARTBEAT_TIMEOUT_SECONDS
    while True:
        await asyncio.sleep(interval)
        try:
            async with app.state.session_factory() as session:
                await sweep_stale_runs(session, timeout_seconds=timeout)
                await session.commit()
        except Exception:
            logger.exception("scan sweep: pass failed (continuing)")


def create_app(
    scanner: Optional[ScannerFn] = None,
    webhook_secret: Optional[str] = ...,  # type: ignore[assignment]
    manifest: Optional[ServiceGroupManifest] = None,
) -> FastAPI:
    """Build a FastAPI application.

    Args:
        scanner: ScannerFn implementation. Defaults to a logging mock.
        webhook_secret: Override secret. Pass `None` to disable validation.
            Defaults to settings.WEBHOOK_SECRET.
        manifest: Service group manifest. Defaults to loading from
            settings.MANIFEST_PATH (or empty if not configured).
    """
    invalidate_scanner = lambda: None  # noqa: E731 — overridden below for the real scanner
    if scanner is None:
        scanner, invalidate_scanner = _build_default_scanner()
    if webhook_secret is ...:  # sentinel — use settings
        webhook_secret = settings.WEBHOOK_SECRET
    # DB-managed manifest (FEAT-024) only in production, i.e. when no manifest
    # was injected. Tests pass an explicit manifest and keep it (no DB
    # assembly), so multi-project wiring never perturbs the test fixtures.
    manifest_db_managed = manifest is None
    if manifest is None:
        manifest = _load_default_manifest()
    else:
        # When a manifest is passed programmatically (e.g. from tests),
        # still enforce the layout invariant the YAML loader checks.
        manifest.validate_layout()

    # Loud warning if production-style runtime has no secret configured:
    # any internet-reachable caller could trigger scans without one.
    if not webhook_secret:
        logger.warning(
            "WEBHOOK_SECRET is not set — webhook token validation is DISABLED. "
            "This is fine for local dev / tests, but NEVER deploy this way. "
            "Set WEBHOOK_SECRET in your environment / .env."
        )

    coordinator = ScanCoordinator(scanner)

    app = FastAPI(title=settings.PROJECT_NAME, lifespan=_lifespan)
    app.state.coordinator = coordinator
    app.state.webhook_secret = webhook_secret
    app.state.manifest = manifest
    # Session factory exposed via app.state so admin routes can build
    # their own session per request (web handlers should not share the
    # scan-time session). Tests can stub this with an in-memory engine.
    app.state.session_factory = get_session_factory()
    # Drops the memoized RealScanner so the next scan rebuilds its engines
    # and re-reads `settings` — the hot-reload lever for /admin/config writes.
    app.state.invalidate_scanner = invalidate_scanner
    # Multi-project (FEAT-024): whether the manifest is assembled from the DB
    # (production) vs an injected fixture (tests). `reload_manifest` rebuilds
    # app.state.manifest from the DB after projects/services change.
    app.state.manifest_db_managed = manifest_db_managed

    async def reload_manifest() -> None:
        # Only rebuild from DB in production; injected-manifest (test) apps
        # keep their fixture untouched.
        if not getattr(app.state, "manifest_db_managed", False):
            return
        from app.services.project_store import build_manifest_from_db
        async with app.state.session_factory() as session:
            app.state.manifest = await build_manifest_from_db(session)

    app.state.reload_manifest = reload_manifest

    # All API routes (including /healthz) live under the configured prefix.
    app.include_router(api_router, prefix=settings.API_PREFIX)

    # ALSO mount /healthz at the root path for liveness/readiness probes that
    # can't be configured to hit a custom prefix (typical k8s default probes).
    # Same handler, two URLs.
    app.include_router(health_router, tags=["health"])

    return app


def _load_default_manifest() -> ServiceGroupManifest:
    if settings.MANIFEST_PATH:
        logger.info("loading manifest from %s", settings.MANIFEST_PATH)
        return load_manifest(settings.MANIFEST_PATH)
    logger.warning(
        "MANIFEST_PATH not set — running with empty manifest. "
        "All webhook events will be ignored until a manifest is loaded."
    )
    return ServiceGroupManifest()


# Module-level app instance for `uvicorn app.main:app`
app = create_app()


def main() -> None:
    """Entry point for `python -m app.main` or the `gitlab-scanner` console script."""
    import uvicorn

    setup_logging(settings.LOG_LEVEL)
    uvicorn.run(
        "app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        log_level=settings.LOG_LEVEL.lower(),
        reload=False,
    )


if __name__ == "__main__":
    main()
