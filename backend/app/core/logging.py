"""Centralized logging setup."""
import logging
from typing import Optional


def setup_logging(level: Optional[str] = None) -> None:
    """Configure root logger. Called once at app startup."""
    logging.basicConfig(
        level=level or "INFO",
        format="%(asctime)s %(levelname)s %(name)s — %(message)s",
        force=True,  # override any prior basicConfig (uvicorn may have set one)
    )
