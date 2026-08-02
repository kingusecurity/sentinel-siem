"""Scanner Events for Sentinel SIEM.

Scanner event definitions.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ScannerEvent:
    """Base scanner event."""

    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    event_type: str = ""
    scanner_id: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScannerLoadedEvent(ScannerEvent):
    """Scanner loaded event."""

    event_type: str = "scanner.loaded"
    version: str = ""


@dataclass
class ScannerUnloadedEvent(ScannerEvent):
    """Scanner unloaded event."""

    event_type: str = "scanner.unloaded"


@dataclass
class ScannerStartedEvent(ScannerEvent):
    """Scanner started event."""

    event_type: str = "scanner.started"
    execution_id: str = ""


@dataclass
class ScannerCompletedEvent(ScannerEvent):
    """Scanner completed event."""

    event_type: str = "scanner.completed"
    execution_id: str = ""
    duration_seconds: float = 0
    findings_count: int = 0


@dataclass
class ScannerFailedEvent(ScannerEvent):
    """Scanner failed event."""

    event_type: str = "scanner.failed"
    execution_id: str = ""
    error: str = ""
    error_code: str = ""


@dataclass
class ScannerTimedOutEvent(ScannerEvent):
    """Scanner timed out event."""

    event_type: str = "scanner.timed_out"
    execution_id: str = ""
    timeout_seconds: int = 0


@dataclass
class ScannerCancelledEvent(ScannerEvent):
    """Scanner cancelled event."""

    event_type: str = "scanner.cancelled"
    execution_id: str = ""


@dataclass
class PluginInstalledEvent(ScannerEvent):
    """Plugin installed event."""

    event_type: str = "plugin.installed"
    plugin_name: str = ""
    plugin_version: str = ""


@dataclass
class PluginRemovedEvent(ScannerEvent):
    """Plugin removed event."""

    event_type: str = "plugin.removed"
    plugin_name: str = ""


@dataclass
class PluginEnabledEvent(ScannerEvent):
    """Plugin enabled event."""

    event_type: str = "plugin.enabled"
    plugin_name: str = ""


@dataclass
class PluginDisabledEvent(ScannerEvent):
    """Plugin disabled event."""

    event_type: str = "plugin.disabled"
    plugin_name: str = ""


@dataclass
class ExecutionQueuedEvent(ScannerEvent):
    """Execution queued event."""

    event_type: str = "execution.queued"
    execution_id: str = ""
    priority: str = ""


@dataclass
class ExecutionStartedEvent(ScannerEvent):
    """Execution started event."""

    event_type: str = "execution.started"
    execution_id: str = ""
    worker_id: str = ""


@dataclass
class ExecutionCompletedEvent(ScannerEvent):
    """Execution completed event."""

    event_type: str = "execution.completed"
    execution_id: str = ""
    duration_seconds: float = 0


@dataclass
class ExecutionFailedEvent(ScannerEvent):
    """Execution failed event."""

    event_type: str = "execution.failed"
    execution_id: str = ""
    error: str = ""


@dataclass
class HealthCheckEvent(ScannerEvent):
    """Health check event."""

    event_type: str = "scanner.health_check"
    status: str = ""
    details: dict[str, Any] = field(default_factory=dict)
