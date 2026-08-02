"""Scanner Events for Sentinel SIEM.

Event definitions and publishing.
"""

from app.scanners.events.scanner_events import (
    ScannerEvent,
    ScannerLoadedEvent,
    ScannerUnloadedEvent,
    ScannerStartedEvent,
    ScannerCompletedEvent,
    ScannerFailedEvent,
    ScannerTimedOutEvent,
    ScannerCancelledEvent,
    PluginInstalledEvent,
    PluginRemovedEvent,
    PluginEnabledEvent,
    PluginDisabledEvent,
    ExecutionQueuedEvent,
    ExecutionStartedEvent,
    ExecutionCompletedEvent,
    ExecutionFailedEvent,
    HealthCheckEvent,
)
from app.scanners.events.publisher import ScannerEventPublisher

__all__ = [
    # Base
    "ScannerEvent",
    # Scanner events
    "ScannerLoadedEvent",
    "ScannerUnloadedEvent",
    "ScannerStartedEvent",
    "ScannerCompletedEvent",
    "ScannerFailedEvent",
    "ScannerTimedOutEvent",
    "ScannerCancelledEvent",
    # Plugin events
    "PluginInstalledEvent",
    "PluginRemovedEvent",
    "PluginEnabledEvent",
    "PluginDisabledEvent",
    # Execution events
    "ExecutionQueuedEvent",
    "ExecutionStartedEvent",
    "ExecutionCompletedEvent",
    "ExecutionFailedEvent",
    # Health
    "HealthCheckEvent",
    # Publisher
    "ScannerEventPublisher",
]
