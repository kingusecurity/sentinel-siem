"""Queue exceptions for Sentinel SIEM.

Exceptions representing message queue errors. These are raised
during message publishing, consumption, and queue management.
"""

from __future__ import annotations

from typing import Any

from app.core.exceptions.base import ErrorContext, SentinelException
from app.core.exceptions.codes import QueueErrors
from app.core.exceptions.constants import Category, Severity


class QueueException(SentinelException):
    """Base class for all queue exceptions."""

    def __init__(
        self,
        message: str,
        *,
        queue_name: str | None = None,
        error_code: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._queue_name = queue_name
        super().__init__(
            message,
            error_code=error_code,
            user_message=user_message,
            severity=Severity.HIGH,
            category=Category.QUEUE,
            context=context,
            cause=cause,
            **kwargs,
        )

    @property
    def queue_name(self) -> str | None:
        return self._queue_name


class QueueConnectionError(QueueException):
    """Raised when a queue connection fails."""

    def __init__(
        self,
        queue_name: str = "default",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            f"Queue connection failed: {queue_name}",
            queue_name=queue_name,
            error_code=QueueErrors.CONNECTION_FAILED.code,
            user_message=user_message or "The message queue is unavailable.",
            severity=Severity.CRITICAL,
            context=context,
            cause=cause,
            retryable=True,
            http_status=503,
            **kwargs,
        )


class QueuePublishError(QueueException):
    """Raised when a message fails to publish."""

    def __init__(
        self,
        queue_name: str,
        message_id: str = "",
        reason: str = "",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._message_id = message_id
        msg = f"Failed to publish message to queue '{queue_name}'"
        if message_id:
            msg += f" (id={message_id})"
        if reason:
            msg += f": {reason}"
        super().__init__(
            msg,
            queue_name=queue_name,
            error_code=QueueErrors.PUBLISH_FAILED.code,
            user_message=user_message or "Failed to send the message.",
            context=context,
            cause=cause,
            retryable=True,
            **kwargs,
        )

    @property
    def message_id(self) -> str:
        return self._message_id


class QueueConsumeError(QueueException):
    """Raised when a message fails to consume."""

    def __init__(
        self,
        queue_name: str,
        message_id: str = "",
        reason: str = "",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._message_id = message_id
        msg = f"Failed to consume message from queue '{queue_name}'"
        if message_id:
            msg += f" (id={message_id})"
        if reason:
            msg += f": {reason}"
        super().__init__(
            msg,
            queue_name=queue_name,
            error_code=QueueErrors.CONSUME_FAILED.code,
            user_message=user_message or "Failed to process the message.",
            context=context,
            cause=cause,
            retryable=True,
            **kwargs,
        )

    @property
    def message_id(self) -> str:
        return self._message_id


class QueueFullError(QueueException):
    """Raised when a queue is full."""

    def __init__(
        self,
        queue_name: str,
        capacity: int | None = None,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._capacity = capacity
        msg = f"Queue '{queue_name}' is full"
        if capacity:
            msg += f" (capacity={capacity})"
        super().__init__(
            msg,
            queue_name=queue_name,
            error_code=QueueErrors.QUEUE_FULL.code,
            user_message=user_message or "The message queue is full. Please try again later.",
            context=context,
            retryable=True,
            http_status=503,
            **kwargs,
        )

    @property
    def capacity(self) -> int | None:
        return self._capacity


class MessageSerializationError(QueueException):
    """Raised when a message fails to serialize."""

    def __init__(
        self,
        queue_name: str,
        format: str = "json",
        reason: str = "",
        *,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._format = format
        super().__init__(
            f"Failed to serialize message for queue '{queue_name}' ({format})",
            queue_name=queue_name,
            error_code=QueueErrors.SERIALIZATION_FAILED.code,
            severity=Severity.MEDIUM,
            context=context,
            cause=cause,
            **kwargs,
        )

    @property
    def format(self) -> str:
        return self._format
