"""Application Events for Sentinel SIEM.

Immutable events that represent something that happened in the application.
No infrastructure dependencies.

Example:
    event = AssessmentCreatedEvent(
        assessment_id="assessment-1",
        name="Q4 Audit"
    )
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class ApplicationEvent:
    """Base class for application events.

    Application events are:
    - Immutable (frozen dataclass)
    - Timestamped
    - Carry only relevant data
    - Used for cross-cutting concerns
    """

    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    occurred_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: dict[str, Any] = field(default_factory=dict)
    correlation_id: str | None = None

    def __str__(self) -> str:
        return f"{self.__class__.__name__}(event_id='{self.event_id}')"


@dataclass(frozen=True)
class AssessmentCreatedEvent(ApplicationEvent):
    """Event emitted when an assessment is created."""

    assessment_id: str = ""
    name: str = ""


@dataclass(frozen=True)
class AssessmentCompletedEvent(ApplicationEvent):
    """Event emitted when an assessment is completed."""

    assessment_id: str = ""
    completed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass(frozen=True)
class FindingDiscoveredEvent(ApplicationEvent):
    """Event emitted when a finding is discovered."""

    finding_id: str = ""
    severity: str = ""
    asset_id: str | None = None


@dataclass(frozen=True)
class FindingResolvedEvent(ApplicationEvent):
    """Event emitted when a finding is resolved."""

    finding_id: str = ""
    resolution: str = ""


@dataclass(frozen=True)
class ReportGeneratedEvent(ApplicationEvent):
    """Event emitted when a report is generated."""

    report_id: str = ""
    report_type: str = ""


@dataclass(frozen=True)
class PluginLoadedEvent(ApplicationEvent):
    """Event emitted when a plugin is loaded."""

    plugin_id: str = ""
    name: str = ""
    version: str = ""


@dataclass(frozen=True)
class AssetRegisteredEvent(ApplicationEvent):
    """Event emitted when an asset is registered."""

    asset_id: str = ""
    hostname: str | None = None
    ip_address: str | None = None


@dataclass(frozen=True)
class UserCreatedEvent(ApplicationEvent):
    """Event emitted when a user is created."""

    user_id: str = ""
    email: str = ""


@dataclass(frozen=True)
class SecurityAlertEvent(ApplicationEvent):
    """Event emitted for security alerts."""

    alert_type: str = ""
    severity: str = ""
    details: dict[str, Any] = field(default_factory=dict)
