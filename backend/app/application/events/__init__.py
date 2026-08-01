"""Application Events for Sentinel SIEM.

Immutable events representing something that happened in the application.
No infrastructure dependencies.

Events:
- AssessmentCreatedEvent
- AssessmentCompletedEvent
- FindingDiscoveredEvent
- FindingResolvedEvent
- ReportGeneratedEvent
- PluginLoadedEvent
- AssetRegisteredEvent
- UserCreatedEvent
- SecurityAlertEvent
"""

from app.application.events.application_event import (
    ApplicationEvent,
    AssessmentCreatedEvent,
    AssessmentCompletedEvent,
    FindingDiscoveredEvent,
    FindingResolvedEvent,
    ReportGeneratedEvent,
    PluginLoadedEvent,
    AssetRegisteredEvent,
    UserCreatedEvent,
    SecurityAlertEvent,
)

from app.application.events.publisher import EventPublisher, EventBus
from app.application.events.subscriber import (
    IEventHandler,
    EventSubscriber,
    EventSubscription,
)

__all__ = [
    # Events
    "ApplicationEvent",
    "AssessmentCreatedEvent",
    "AssessmentCompletedEvent",
    "FindingDiscoveredEvent",
    "FindingResolvedEvent",
    "ReportGeneratedEvent",
    "PluginLoadedEvent",
    "AssetRegisteredEvent",
    "UserCreatedEvent",
    "SecurityAlertEvent",
    # Publisher
    "EventPublisher",
    "EventBus",
    # Subscriber
    "IEventHandler",
    "EventSubscriber",
    "EventSubscription",
]
