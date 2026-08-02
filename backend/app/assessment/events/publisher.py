"""Event Publisher for Sentinel SIEM.

Assessment event publishing.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Callable

import structlog

from app.assessment.models.assessment import Assessment
from app.assessment.events.assessment_events import (
    AssessmentCreatedEvent,
    AssessmentQueuedEvent,
    AssessmentStartedEvent,
    AssessmentPausedEvent,
    AssessmentResumedEvent,
    AssessmentCompletedEvent,
    AssessmentCancelledEvent,
    AssessmentFailedEvent,
    AssessmentArchivedEvent,
)

logger = structlog.get_logger()


class AssessmentEventPublisher:
    """Assessment event publisher.

    Publishes assessment lifecycle events.

    Example:
        publisher = AssessmentEventPublisher()
        publisher.subscribe("assessment.created", my_handler)
        await publisher.publish_created(assessment)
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

    async def _publish(self, event: Any) -> None:
        """Publish event.

        Args:
            event: Event to publish.
        """
        event_type = event.event_type

        # Log event
        self._event_log.append({
            "event_type": event_type,
            "event_id": event.event_id,
            "assessment_id": event.assessment_id,
            "timestamp": event.timestamp,
        })

        logger.info(
            "event_published",
            event_type=event_type,
            event_id=event.event_id,
            assessment_id=event.assessment_id,
        )

        # Notify subscribers
        handlers = self._subscribers.get(event_type, [])
        for handler in handlers:
            try:
                if callable(handler):
                    await handler(event)
            except Exception as e:
                logger.error(
                    "event_handler_error",
                    event_type=event_type,
                    error=str(e),
                )

    async def publish_created(self, assessment: Assessment) -> None:
        """Publish assessment created event.

        Args:
            assessment: Assessment.
        """
        event = AssessmentCreatedEvent(
            assessment_id=str(assessment.id),
            organization_id=str(assessment.organization_id),
            name=assessment.name,
            assessment_type=assessment.assessment_type,
            created_by=str(assessment.created_by),
        )
        await self._publish(event)

    async def publish_queued(self, assessment: Assessment) -> None:
        """Publish assessment queued event.

        Args:
            assessment: Assessment.
        """
        event = AssessmentQueuedEvent(
            assessment_id=str(assessment.id),
            organization_id=str(assessment.organization_id),
            queued_at=datetime.now(timezone.utc).isoformat(),
        )
        await self._publish(event)

    async def publish_started(self, assessment: Assessment) -> None:
        """Publish assessment started event.

        Args:
            assessment: Assessment.
        """
        event = AssessmentStartedEvent(
            assessment_id=str(assessment.id),
            organization_id=str(assessment.organization_id),
            started_at=assessment.started_at.isoformat() if assessment.started_at else "",
            target_count=len(assessment.targets) if assessment.targets else 0,
        )
        await self._publish(event)

    async def publish_paused(self, assessment: Assessment) -> None:
        """Publish assessment paused event.

        Args:
            assessment: Assessment.
        """
        event = AssessmentPausedEvent(
            assessment_id=str(assessment.id),
            organization_id=str(assessment.organization_id),
            paused_at=datetime.now(timezone.utc).isoformat(),
        )
        await self._publish(event)

    async def publish_resumed(self, assessment: Assessment) -> None:
        """Publish assessment resumed event.

        Args:
            assessment: Assessment.
        """
        event = AssessmentResumedEvent(
            assessment_id=str(assessment.id),
            organization_id=str(assessment.organization_id),
            resumed_at=datetime.now(timezone.utc).isoformat(),
        )
        await self._publish(event)

    async def publish_completed(self, assessment: Assessment) -> None:
        """Publish assessment completed event.

        Args:
            assessment: Assessment.
        """
        event = AssessmentCompletedEvent(
            assessment_id=str(assessment.id),
            organization_id=str(assessment.organization_id),
            completed_at=assessment.completed_at.isoformat() if assessment.completed_at else "",
            duration_seconds=assessment.duration or 0,
        )
        await self._publish(event)

    async def publish_cancelled(self, assessment: Assessment) -> None:
        """Publish assessment cancelled event.

        Args:
            assessment: Assessment.
        """
        event = AssessmentCancelledEvent(
            assessment_id=str(assessment.id),
            organization_id=str(assessment.organization_id),
            cancelled_at=assessment.cancelled_at.isoformat() if assessment.cancelled_at else "",
        )
        await self._publish(event)

    async def publish_failed(
        self,
        assessment: Assessment,
        error_message: str = "",
    ) -> None:
        """Publish assessment failed event.

        Args:
            assessment: Assessment.
            error_message: Error message.
        """
        event = AssessmentFailedEvent(
            assessment_id=str(assessment.id),
            organization_id=str(assessment.organization_id),
            failed_at=datetime.now(timezone.utc).isoformat(),
            error_message=error_message or assessment.failure_reason or "",
        )
        await self._publish(event)

    async def publish_archived(self, assessment: Assessment) -> None:
        """Publish assessment archived event.

        Args:
            assessment: Assessment.
        """
        event = AssessmentArchivedEvent(
            assessment_id=str(assessment.id),
            organization_id=str(assessment.organization_id),
            archived_at=datetime.now(timezone.utc).isoformat(),
        )
        await self._publish(event)

    def get_event_log(
        self,
        assessment_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Get event log.

        Args:
            assessment_id: Filter by assessment ID.
            limit: Maximum results.

        Returns:
            List of events.
        """
        events = self._event_log
        if assessment_id:
            events = [e for e in events if e.get("assessment_id") == assessment_id]
        return events[-limit:]
