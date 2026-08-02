"""Normalization Events for Sentinel SIEM.

Event models for normalization activities.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

from app.normalization.canonical.finding import CanonicalFinding


class NormalizationEvent(BaseModel):
    """Base normalization event."""

    event_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    event_type: str
    scanner_id: str
    finding_count: int = 0
    metadata: dict[str, Any] = Field(default_factory=dict)


class NormalizationStartedEvent(NormalizationEvent):
    """Normalization started event."""

    event_type: str = "normalization.started"
    raw_output_size: int = 0


class NormalizationCompletedEvent(NormalizationEvent):
    """Normalization completed event."""

    event_type: str = "normalization.completed"
    duration_ms: float = 0.0
    valid_count: int = 0
    invalid_count: int = 0
    enriched_count: int = 0


class NormalizationFailedEvent(NormalizationEvent):
    """Normalization failed event."""

    event_type: str = "normalization.failed"
    error_message: str = ""
    error_type: str = ""


class FindingNormalizedEvent(NormalizationEvent):
    """Individual finding normalized event."""

    event_type: str = "finding.normalized"
    finding_id: str = ""
    original_data: dict[str, Any] = Field(default_factory=dict)


class FindingEnrichedEvent(NormalizationEvent):
    """Finding enriched event."""

    event_type: str = "finding.enriched"
    finding_id: str = ""
    enrichments_applied: list[str] = Field(default_factory=list)


class FindingValidatedEvent(NormalizationEvent):
    """Finding validated event."""

    event_type: str = "finding.validated"
    finding_id: str = ""
    is_valid: bool = True
    errors: list[str] = Field(default_factory=list)
