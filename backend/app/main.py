"""FastAPI application factory and uvicorn entry point.

Convention follows fastapi/full-stack-fastapi-template:
  - `create_app()` factory builds the app (overridable for tests)
  - `app` module-level instance for uvicorn (`uvicorn app.main:app`)
  - `main()` function for `python -m app.main`
"""
import logging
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


def _build_default_scanner() -> ScannerFn:
    """Return a ScannerFn that constructs RealScanner on first invocation.

    Deferring construction lets `create_app()` run at import time (for
    `uvicorn app.main:app`) without trying to mkdir the cache directory
    or hit the DB. Production wiring only materialises when a webhook
    actually triggers a scan.
    """
    _real: list[RealScanner] = []   # 1-slot box to memoize

    async def lazy_scanner(sc: ServiceChange) -> None:
        if not _real:
            _real.append(RealScanner(
                source=SourceProvider(),
                session_factory=get_session_factory(),
            ))
        await _real[0](sc)

    return lazy_scanner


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
    if scanner is None:
        scanner = _build_default_scanner()
    if webhook_secret is ...:  # sentinel — use settings
        webhook_secret = settings.WEBHOOK_SECRET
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

    app = FastAPI(title=settings.PROJECT_NAME)
    app.state.coordinator = coordinator
    app.state.webhook_secret = webhook_secret
    app.state.manifest = manifest
    # Session factory exposed via app.state so admin routes can build
    # their own session per request (web handlers should not share the
    # scan-time session). Tests can stub this with an in-memory engine.
    app.state.session_factory = get_session_factory()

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
