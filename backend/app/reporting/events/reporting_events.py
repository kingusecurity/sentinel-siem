"""Reporting Events for Sentinel SIEM Reporting Engine.

Event models for reporting activities.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


class ReportingEvent(BaseModel):
    """Base reporting event."""

    event_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    event_type: str
    report_id: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class ReportGenerationStartedEvent(ReportingEvent):
    """Report generation started event."""

    event_type: str = "report.generation.started"
    report_type: str = ""
    finding_count: int = 0


class ReportGeneratedEvent(ReportingEvent):
    """Report generated event."""

    event_type: str = "report.generated"
    report_type: str = ""
    page_count: int = 0
    generation_time_ms: float = 0.0


class ReportExportedEvent(ReportingEvent):
    """Report exported event."""

    event_type: str = "report.exported"
    export_format: str = ""
    file_path: str = ""
    file_size: int = 0


class ReportValidationFailedEvent(ReportingEvent):
    """Report validation failed event."""

    event_type: str = "report.validation.failed"
    errors: list[str] = Field(default_factory=list)


class ReportGenerationFailedEvent(ReportingEvent):
    """Report generation failed event."""

    event_type: str = "report.generation.failed"
    error_message: str = ""
    error_type: str = ""
