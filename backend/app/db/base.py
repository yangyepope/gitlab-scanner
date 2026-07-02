"""SQLAlchemy declarative Base. Imported by models + alembic.

Convention follows fastapi/full-stack-fastapi-template: a single
DeclarativeBase subclass, all ORM models inherit from it.
"""
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Shared declarative base for all ORM models."""
    pass
