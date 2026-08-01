"""Context propagation for Sentinel SIEM logging.

Provides a thread-safe, async-safe context management system using
Python's contextvars. Ensures correlation IDs, request IDs, and
other contextual data automatically propagate across application
layers without explicit parameter passing.

Design decisions:
- Uses contextvars (not threading.local) for native async support
- Context is immutable after binding (copy-on-write semantics)
- Factory functions create fresh context for new requests/tasks
- All context keys are defined in constants.py for consistency

Usage:
    from app.core.logging.context import (
        bind_context,
        get_context,
        get_correlation_id,
        new_request_context,
    )

    # Start a new request context
    ctx = new_request_context()
    print(ctx.correlation_id)  # Auto-generated UUID

    # Bind additional context
    bind_context(user_id="user-123", tenant_id="tenant-456")

    # Retrieve values anywhere in the call stack
    correlation_id = get_correlation_id()
"""

from __future__ import annotations

import contextvars
import uuid
from dataclasses import dataclass, field
from typing import Any


def _generate_id() -> str:
    """Generate a unique identifier for context values."""
    return str(uuid.uuid4())


@dataclass(frozen=True)
class LoggingContext:
    """Immutable snapshot of logging context.

    This dataclass captures the full context at a point in time.
    It is created once per request/task and passed through the
    call stack via contextvars.

    Attributes:
        correlation_id: Unique ID for request correlation across services.
        request_id: Unique ID for the current request.
        session_id: User session identifier.
        trace_id: Distributed tracing trace ID.
        span_id: Distributed tracing span ID.
        environment: Deployment environment.
        service_name: Service identifier.
        service_version: Service version.
        build_id: CI/CD build identifier.
        user_id: Authenticated user ID.
        user_email: Authenticated user email.
        tenant_id: Multi-tenant identifier.
        assessment_id: Assessment context ID.
        scanner_id: Scanner context ID.
        plugin_id: Plugin context ID.
        alert_id: Alert context ID.
        extra: Additional context key-value pairs.
    """

    correlation_id: str = field(default_factory=_generate_id)
    request_id: str = field(default_factory=_generate_id)
    session_id: str | None = None
    trace_id: str | None = None
    span_id: str | None = None
    environment: str | None = None
    service_name: str = "sentinel-siem"
    service_version: str = "0.1.0"
    build_id: str | None = None
    user_id: str | None = None
    user_email: str | None = None
    tenant_id: str | None = None
    assessment_id: str | None = None
    scanner_id: str | None = None
    plugin_id: str | None = None
    alert_id: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert context to a dictionary for structlog binding.

        Only includes non-None values to keep log output clean.

        Returns:
            Dictionary of context key-value pairs.
        """
        result: dict[str, Any] = {
            "correlation_id": self.correlation_id,
            "request_id": self.request_id,
            "service_name": self.service_name,
            "service_version": self.service_version,
        }

        # Optional fields — only include if set
        optional_fields = [
            "session_id",
            "trace_id",
            "span_id",
            "environment",
            "build_id",
            "user_id",
            "user_email",
            "tenant_id",
            "assessment_id",
            "scanner_id",
            "plugin_id",
            "alert_id",
        ]
        for field_name in optional_fields:
            value = getattr(self, field_name)
            if value is not None:
                result[field_name] = value

        # Merge extra context
        result.update(self.extra)

        return result

    def with_updates(self, **kwargs: Any) -> LoggingContext:
        """Create a new context with updated values.

        Returns a new LoggingContext instance with the specified
        fields updated. The original context is not modified.

        Args:
            **kwargs: Fields to update (must be valid LoggingContext fields).

        Returns:
            A new LoggingContext with updates applied.

        Raises:
            TypeError: If an invalid field name is provided.
        """
        # Validate field names
        valid_fields = {f.name for f in self.__dataclass_fields__.values()}
        invalid = set(kwargs.keys()) - valid_fields
        if invalid:
            raise TypeError(
                f"Invalid context fields: {', '.join(sorted(invalid))}"
            )

        # Merge extra if provided
        extra = dict(self.extra)
        if "extra" in kwargs:
            extra.update(kwargs.pop("extra"))

        # Build new instance
        current_dict = {
            f.name: getattr(self, f.name)
            for f in self.__dataclass_fields__.values()
            if f.name != "extra"
        }
        current_dict.update(kwargs)
        current_dict["extra"] = extra

        return LoggingContext(**current_dict)


# ── Context Variables ─────────────────────────────────────

_logging_context: contextvars.ContextVar[LoggingContext | None] = contextvars.ContextVar(
    "sentinel_logging_context",
    default=None,
)


def get_context() -> LoggingContext:
    """Get the current logging context.

    Returns the current context, or a default context if none
    has been bound to the current execution context.

    Returns:
        The current LoggingContext instance.
    """
    ctx = _logging_context.get()
    if ctx is None:
        ctx = LoggingContext()
        _logging_context.set(ctx)
    return ctx


def bind_context(**kwargs: Any) -> LoggingContext:
    """Bind values to the current logging context.

    Creates a new context with the specified values merged in,
    and sets it as the current context.

    Args:
        **kwargs: Context values to bind.

    Returns:
        The updated LoggingContext instance.

    Example:
        bind_context(user_id="user-123", correlation_id="req-abc")
    """
    current = get_context()
    updated = current.with_updates(**kwargs)
    _logging_context.set(updated)
    return updated


def new_request_context(
    correlation_id: str | None = None,
    request_id: str | None = None,
    **kwargs: Any,
) -> LoggingContext:
    """Create a fresh context for a new request.

    Call this at the start of each incoming request to establish
    a new correlation context. Generates new IDs if not provided.

    Args:
        correlation_id: Optional correlation ID (auto-generated if None).
        request_id: Optional request ID (auto-generated if None).
        **kwargs: Additional context values.

    Returns:
        A new LoggingContext and sets it as the current context.
    """
    ctx = LoggingContext(
        correlation_id=correlation_id or _generate_id(),
        request_id=request_id or _generate_id(),
        **kwargs,
    )
    _logging_context.set(ctx)
    return ctx


def clear_context() -> None:
    """Clear the current logging context.

    Resets the context to None. The next call to get_context()
    will return a fresh default context.
    """
    _logging_context.set(None)


def get_correlation_id() -> str:
    """Get the current correlation ID.

    Returns:
        The correlation ID, or a new one if no context exists.
    """
    return get_context().correlation_id


def get_request_id() -> str:
    """Get the current request ID.

    Returns:
        The request ID, or a new one if no context exists.
    """
    return get_context().request_id


def get_user_id() -> str | None:
    """Get the current user ID.

    Returns:
        The user ID, or None if not set.
    """
    return get_context().user_id


def get_tenant_id() -> str | None:
    """Get the current tenant ID.

    Returns:
        The tenant ID, or None if not set.
    """
    return get_context().tenant_id


def context_processor(
    logger: Any,
    method_name: str,
    event_dict: dict[str, Any],
) -> dict[str, Any]:
    """Structlog processor that injects logging context.

    Merges the current LoggingContext into the event dict.
    This processor should be placed early in the chain.

    Args:
        logger: The logger instance (unused).
        method_name: The log method name (unused).
        event_dict: The log event dictionary.

    Returns:
        The event dictionary with context values merged in.
    """
    ctx = get_context()
    event_dict.update(ctx.to_dict())
    return event_dict
