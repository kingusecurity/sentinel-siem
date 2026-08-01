"""Event Publisher interface for Sentinel SIEM.

Interface for publishing application events.
No infrastructure dependencies.

Example:
    publisher = EventPublisher()
    await publisher.publish(AssessmentCreatedEvent(assessment_id="1"))
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Callable


class EventPublisher(ABC):
    """Interface for publishing application events.

    The publisher:
    - Publishes events to subscribers
    - Supports async handlers
    - Supports multiple handlers per event type
    """

    @abstractmethod
    async def publish(self, event: Any) -> None:
        """Publish an event.

        Args:
            event: The event to publish.
        """
        ...

    @abstractmethod
    async def publish_batch(self, events: list[Any]) -> None:
        """Publish multiple events.

        Args:
            events: List of events to publish.
        """
        ...


class EventBus(EventPublisher):
    """Interface for event bus with subscription support."""

    @abstractmethod
    def subscribe(
        self,
        event_type: type,
        handler: Callable[..., Any],
    ) -> None:
        """Subscribe to an event type.

        Args:
            event_type: The event type to subscribe to.
            handler: The event handler.
        """
        ...

    @abstractmethod
    def unsubscribe(
        self,
        event_type: type,
        handler: Callable[..., Any],
    ) -> None:
        """Unsubscribe from an event type.

        Args:
            event_type: The event type.
            handler: The handler to remove.
        """
        ...

    @abstractmethod
    async def start(self) -> None:
        """Start the event bus."""
        ...

    @abstractmethod
    async def stop(self) -> None:
        """Stop the event bus."""
        ...
