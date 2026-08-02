"""Correlation Events for Sentinel SIEM.

Event models for correlation activities.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


class CorrelationEvent(BaseModel):
    """Base correlation event."""

    event_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    event_type: str
    finding_count: int = 0
    metadata: dict[str, Any] = Field(default_factory=dict)


class CorrelationStartedEvent(CorrelationEvent):
    """Correlation started event."""

    event_type: str = "correlation.started"
    input_count: int = 0


class FindingGroupedEvent(CorrelationEvent):
    """Finding grouped event."""

    event_type: str = "finding.grouped"
    finding_id: str = ""
    group_id: str = ""
    group_key: str = ""


class FindingMergedEvent(CorrelationEvent):
    """Finding merged event."""

    event_type: str = "finding.merged"
    correlation_id: str = ""
    source_count: int = 0
    scanner_sources: list[str] = Field(default_factory=list)


class CorrelationCompletedEvent(CorrelationEvent):
    """Correlation completed event."""

    event_type: str = "correlation.completed"
    input_count: int = 0
    output_count: int = 0
    duration_ms: float = 0.0
    correlation_rate: float = 0.0


class CorrelationFailedEvent(CorrelationEvent):
    """Correlation failed event."""

    event_type: str = "correlation.failed"
    error_message: str = ""
    error_type: str = ""
