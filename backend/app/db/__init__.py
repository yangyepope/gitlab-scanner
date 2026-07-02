"""Database layer — SQLAlchemy ORM + async engine.

Re-export the most-used symbols for convenient `from app.db import X`.
"""
from .base import Base
from .models import (
    AIPlanRunRow,
    CrossServiceLinkRow,
    FindingInterfaceLinkRow,
    FindingRow,
    FindingVerdictRow,
    InterfaceRiskRunRow,
    ScanRunRow,
    ServiceFeignInterfaceRow,
    ServiceFeignMethodRow,
    ServiceInterfaceRow,
    ServiceKnowledgeDocRow,
    ServiceOutboundCallRow,
)
from .session import (
    dispose_engine,
    get_db_session,
    get_engine,
    get_session_factory,
    make_sqlite_engine,
)

__all__ = [
    "AIPlanRunRow",
    "Base",
    "CrossServiceLinkRow",
    "FindingInterfaceLinkRow",
    "FindingRow",
    "FindingVerdictRow",
    "InterfaceRiskRunRow",
    "ScanRunRow",
    "ServiceFeignInterfaceRow",
    "ServiceFeignMethodRow",
    "ServiceInterfaceRow",
    "ServiceKnowledgeDocRow",
    "ServiceOutboundCallRow",
    "dispose_engine",
    "get_db_session",
    "get_engine",
    "get_session_factory",
    "make_sqlite_engine",
]
