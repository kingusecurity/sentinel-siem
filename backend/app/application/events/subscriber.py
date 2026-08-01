"""Event Subscriber interface for Sentinel SIEM.

Interface for subscribing to application events.
No infrastructure dependencies.

Example:
    subscriber = EventSubscriber()
    await subscriber.subscribe(AssessmentCreatedEvent, handle_assessment_created)
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Callable


class IEventHandler(ABC):
    """Interface for event handlers."""

    @abstractmethod
    async def handle(self, event: Any) -> None:
        """Handle an event.

        Args:
            event: The event to handle.
        """
        ...


class EventSubscriber(ABC):
    """Interface for event subscribers."""

    @abstractmethod
    async def subscribe(
        self,
        event_type: type,
        handler: IEventHandler | Callable[..., Any],
    ) -> None:
        """Subscribe to an event type.

        Args:
            event_type: The event type to subscribe to.
            handler: The event handler.
        """
        ...

    @abstractmethod
    async def unsubscribe(
        self,
        event_type: type,
        handler: IEventHandler | Callable[..., Any],
    ) -> None:
        """Unsubscribe from an event type.

        Args:
            event_type: The event type.
            handler: The handler to remove.
        """
        ...

    @abstractmethod
    async def start(self) -> None:
        """Start listening for events."""
        ...

    @abstractmethod
    async def stop(self) -> None:
        """Stop listening for events."""
        ...


class EventSubscription:
    """Represents an event subscription."""

    def __init__(
        self,
        event_type: type,
        handler: IEventHandler | Callable[..., Any],
    ) -> None:
        """Initialize the subscription.

        Args:
            event_type: The event type.
            handler: The event handler.
        """
        self.event_type = event_type
        self.handler = handler
        self.is_active = True

    def cancel(self) -> None:
        """Cancel the subscription."""
        self.is_active = False
