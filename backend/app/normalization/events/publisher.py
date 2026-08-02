"""Event Publisher for Sentinel SIEM.

Event publishing for normalization activities.
"""

from __future__ import annotations

from typing import Any, Callable
import structlog

from app.normalization.events.normalization_events import NormalizationEvent

logger = structlog.get_logger()


class EventPublisher:
    """Event publisher.

    Publishes normalization events.

    Example:
        publisher = EventPublisher()
        publisher.subscribe(handler)
        publisher.publish(event)
    """

    def __init__(self) -> None:
        """Initialize publisher."""
        self._handlers: list[Callable[[NormalizationEvent], Any]] = []

    def subscribe(
        self,
        handler: Callable[[NormalizationEvent], Any],
    ) -> None:
        """Subscribe to events.

        Args:
            handler: Event handler.
        """
        self._handlers.append(handler)

    def unsubscribe(
        self,
        handler: Callable[[NormalizationEvent], Any],
    ) -> None:
        """Unsubscribe from events.

        Args:
            handler: Event handler.
        """
        self._handlers.remove(handler)

    def publish(self, event: NormalizationEvent) -> None:
        """Publish event.

        Args:
            event: Event to publish.
        """
        logger.info(
            "event_published",
            event_type=event.event_type,
            scanner_id=event.scanner_id,
            finding_count=event.finding_count,
        )

        for handler in self._handlers:
            try:
                handler(event)
            except Exception as e:
                logger.error(
                    "event_handler_error",
                    event_type=event.event_type,
                    error=str(e),
                )

    def clear(self) -> None:
        """Clear all handlers."""
        self._handlers.clear()


# Global publisher instance
_default_publisher: EventPublisher | None = None


def get_publisher() -> EventPublisher:
    """Get default event publisher.

    Returns:
        Default publisher.
    """
    global _default_publisher
    if _default_publisher is None:
        _default_publisher = EventPublisher()
    return _default_publisher
