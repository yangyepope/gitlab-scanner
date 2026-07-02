"""Database engine + session factory.

Pattern follows fastapi/full-stack-fastapi-template:
  - One global async engine created lazily on first use
  - `async with session_factory() as session:` for request-scoped sessions
  - FastAPI dependency `get_db_session` yields one per request

Tests use the `make_sqlite_engine()` helper for in-memory SQLite.
"""
from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import settings

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def _build_engine(url: str | None = None) -> AsyncEngine:
    """Construct the async engine, honoring Settings."""
    db_url = url or settings.DATABASE_URL

    kwargs: dict[str, object] = {
        "echo": settings.DB_ECHO,
    }
    # Pool args only apply to non-SQLite drivers
    if not db_url.startswith("sqlite"):
        kwargs["pool_size"] = settings.DB_POOL_SIZE
        kwargs["max_overflow"] = settings.DB_POOL_MAX_OVERFLOW
        kwargs["pool_pre_ping"] = True

    return create_async_engine(db_url, **kwargs)


def get_engine() -> AsyncEngine:
    """Return the process-global async engine (lazy init)."""
    global _engine, _session_factory
    if _engine is None:
        _engine = _build_engine()
        _session_factory = async_sessionmaker(
            _engine, expire_on_commit=False, class_=AsyncSession
        )
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Return the process-global session factory (lazy init)."""
    if _session_factory is None:
        get_engine()
    assert _session_factory is not None
    return _session_factory


async def get_db_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency: yields a session and closes it on request end."""
    factory = get_session_factory()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def dispose_engine() -> None:
    """Tear down the engine (used in tests and graceful shutdown)."""
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _session_factory = None


# ── Test helpers ────────────────────────────────────────────────────


def make_sqlite_engine() -> AsyncEngine:
    """Return a fresh in-memory SQLite engine for tests.

    Bypasses the process-global cache so each test gets isolation.
    """
    return create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        echo=False,
    )
