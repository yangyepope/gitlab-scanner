"""Scan task lifecycle models."""
from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field

from .service import ServiceChange


class ScanStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"
    DEDUPED = "deduped"


class ScanTask(BaseModel):
    """A scan task tracked by the coordinator. Mutable: status updates in place."""

    task_id: str
    service_change: ServiceChange
    status: ScanStatus
    created_at: datetime = Field(default_factory=datetime.now)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    error: str | None = None
