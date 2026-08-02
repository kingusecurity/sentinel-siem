"""Event Publisher for Sentinel SIEM.

Scanner event publishing.
"""

from __future__ import annotations

from typing import Any, Callable

import structlog

from app.scanners.events.scanner_events import (
    ScannerEvent,
    ScannerLoadedEvent,
    ScannerStartedEvent,
    ScannerCompletedEvent,
    ScannerFailedEvent,
    ScannerTimedOutEvent,
    ScannerCancelledEvent,
    PluginInstalledEvent,
    PluginRemovedEvent,
)

logger = structlog.get_logger()


class ScannerEventPublisher:
    """Scanner event publisher.

    Publishes scanner events.

    Example:
        publisher = ScannerEventPublisher()
        publisher.subscribe("scanner.started", my_handler)
        await publisher.publish_loaded(scanner_id, version)
    """

    def __init__(self) -> None:
        """Initialize publisher."""
        self._subscribers: dict[str, list[Callable[..., Any]]] = {}
        self._event_log: list[dict[str, Any]] = []

    def subscribe(
        self,
        event_type: str,
        handler: Callable[..., Any],
    ) -> None:
        """Subscribe to event.

        Args:
            event_type: Event type.
            handler: Event handler.
        """
        if event_type not in self._subscribers:
            self._subscribers[event_type] = []
        self._subscribers[event_type].append(handler)

    def unsubscribe(
        self,
        event_type: str,
        handler: Callable[..., Any],
    ) -> None:
        """Unsubscribe from event.

        Args:
            event_type: Event type.
            handler: Event handler.
        """
        if event_type in self._subscribers:
            self._subscribers[event_type] = [
                h for h in self._subscribers[event_type] if h != handler
            ]

    async def _publish(self, event: ScannerEvent) -> None:
        """Publish event.

        Args:
            event: Event to publish.
        """
        event_type = event.event_type

        # Log event
        self._event_log.append({
            "event_type": event_type,
            "event_id": event.event_id,
            "scanner_id": event.scanner_id,
            "timestamp": event.timestamp,
        })

        logger.info(
            "scanner_event_published",
            event_type=event_type,
            event_id=event.event_id,
            scanner_id=event.scanner_id,
        )

        # Notify subscribers
        handlers = self._subscribers.get(event_type, [])
        for handler in handlers:
            try:
                if callable(handler):
                    if hasattr(handler, '__await__'):
                        await handler(event)
                    else:
                        handler(event)
            except Exception as e:
                logger.error(
                    "event_handler_error",
                    event_type=event_type,
                    error=str(e),
                )

    async def publish_loaded(
        self,
        scanner_id: str,
        version: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Publish scanner loaded event.

        Args:
            scanner_id: Scanner ID.
            version: Scanner version.
            metadata: Additional metadata.
        """
        event = ScannerLoadedEvent(
            scanner_id=scanner_id,
            version=version,
            metadata=metadata or {},
        )
        await self._publish(event)

    async def publish_started(
        self,
        scanner_id: str,
        execution_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Publish scanner started event.

        Args:
            scanner_id: Scanner ID.
            execution_id: Execution ID.
            metadata: Additional metadata.
        """
        event = ScannerStartedEvent(
            scanner_id=scanner_id,
            execution_id=execution_id,
            metadata=metadata or {},
        )
        await self._publish(event)

    async def publish_completed(
        self,
        scanner_id: str,
        execution_id: str,
        duration_seconds: float = 0,
        findings_count: int = 0,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Publish scanner completed event.

        Args:
            scanner_id: Scanner ID.
            execution_id: Execution ID.
            duration_seconds: Duration.
            findings_count: Findings count.
            metadata: Additional metadata.
        """
        event = ScannerCompletedEvent(
            scanner_id=scanner_id,
            execution_id=execution_id,
            duration_seconds=duration_seconds,
            findings_count=findings_count,
            metadata=metadata or {},
        )
        await self._publish(event)

    async def publish_failed(
        self,
        scanner_id: str,
        execution_id: str,
        error: str = "",
        error_code: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Publish scanner failed event.

        Args:
            scanner_id: Scanner ID.
            execution_id: Execution ID.
            error: Error message.
            error_code: Error code.
            metadata: Additional metadata.
        """
        event = ScannerFailedEvent(
            scanner_id=scanner_id,
            execution_id=execution_id,
            error=error,
            error_code=error_code,
            metadata=metadata or {},
        )
        await self._publish(event)

    async def publish_timed_out(
        self,
        scanner_id: str,
        execution_id: str,
        timeout_seconds: int = 0,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Publish scanner timed out event.

        Args:
            scanner_id: Scanner ID.
            execution_id: Execution ID.
            timeout_seconds: Timeout.
            metadata: Additional metadata.
        """
        event = ScannerTimedOutEvent(
            scanner_id=scanner_id,
            execution_id=execution_id,
            timeout_seconds=timeout_seconds,
            metadata=metadata or {},
        )
        await self._publish(event)

    async def publish_cancelled(
        self,
        scanner_id: str,
        execution_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Publish scanner cancelled event.

        Args:
            scanner_id: Scanner ID.
            execution_id: Execution ID.
            metadata: Additional metadata.
        """
        event = ScannerCancelledEvent(
            scanner_id=scanner_id,
            execution_id=execution_id,
            metadata=metadata or {},
        )
        await self._publish(event)

    async def publish_plugin_installed(
        self,
        scanner_id: str,
        plugin_name: str,
        plugin_version: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Publish plugin installed event.

        Args:
            scanner_id: Scanner ID.
            plugin_name: Plugin name.
            plugin_version: Plugin version.
            metadata: Additional metadata.
        """
        event = PluginInstalledEvent(
            scanner_id=scanner_id,
            plugin_name=plugin_name,
            plugin_version=plugin_version,
            metadata=metadata or {},
        )
        await self._publish(event)

    async def publish_plugin_removed(
        self,
        scanner_id: str,
        plugin_name: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Publish plugin removed event.

        Args:
            scanner_id: Scanner ID.
            plugin_name: Plugin name.
            metadata: Additional metadata.
        """
        event = PluginRemovedEvent(
            scanner_id=scanner_id,
            plugin_name=plugin_name,
            metadata=metadata or {},
        )
        await self._publish(event)

    def get_event_log(
        self,
        scanner_id: str | None = None,
        event_type: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Get event log.

        Args:
            scanner_id: Filter by scanner ID.
            event_type: Filter by event type.
            limit: Maximum results.

        Returns:
            List of events.
        """
        events = self._event_log

        if scanner_id:
            events = [e for e in events if e.get("scanner_id") == scanner_id]

        if event_type:
            events = [e for e in events if e.get("event_type") == event_type]

        return events[-limit:]
