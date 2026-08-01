"""Error context management for Sentinel SIEM.

Provides context management for exception handling, including
correlation ID propagation, error context builders, and
context-aware exception raising.
"""

from __future__ import annotations

import contextvars
import uuid
from typing import Any, TypeVar

from app.core.exceptions.base import ErrorContext, SentinelException


# ── Context Variables ─────────────────────────────────────

_error_context_var: contextvars.ContextVar[ErrorContext | None] = contextvars.ContextVar(
    "sentinel_error_context",
    default=None,
)


def get_error_context() -> ErrorContext:
    """Get the current error context.

    Returns the current context, or a default context if none
    has been set.

    Returns:
        The current ErrorContext instance.
    """
    ctx = _error_context_var.get()
    if ctx is None:
        ctx = ErrorContext()
        _error_context_var.set(ctx)
    return ctx


def set_error_context(context: ErrorContext) -> None:
    """Set the current error context.

    Args:
        context: The context to set.
    """
    _error_context_var.set(context)


def clear_error_context() -> None:
    """Clear the current error context."""
    _error_context_var.set(None)


def bind_error_context(**kwargs: Any) -> ErrorContext:
    """Bind values to the current error context.

    Creates a new context with the specified values merged in,
    and sets it as the current context.

    Args:
        **kwargs: Context values to bind.

    Returns:
        The updated ErrorContext instance.
    """
    current = get_error_context()
    extra = dict(current.extra)
    extra.update(kwargs)
    new_ctx = ErrorContext(
        correlation_id=current.correlation_id,
        request_id=current.request_id,
        user_id=current.user_id,
        tenant_id=current.tenant_id,
        session_id=current.session_id,
        trace_id=current.trace_id,
        span_id=current.span_id,
        operation=current.operation,
        resource=current.resource,
        service_name=current.service_name,
        environment=current.environment,
        extra=extra,
    )
    _error_context_var.set(new_ctx)
    return new_ctx


# ── Context Builder ───────────────────────────────────────

class ErrorContextBuilder:
    """Builder for constructing ErrorContext instances.

    Provides a fluent API for building error context.

    Example:
        ctx = (
            ErrorContextBuilder()
            .with_correlation_id("req-123")
            .with_user_id("user-456")
            .with_operation("create_assessment")
            .with_resource("assessment/789")
            .build()
        )
    """

    def __init__(self) -> None:
        self._correlation_id = str(uuid.uuid4())
        self._request_id: str | None = None
        self._user_id: str | None = None
        self._tenant_id: str | None = None
        self._session_id: str | None = None
        self._trace_id: str | None = None
        self._span_id: str | None = None
        self._operation: str | None = None
        self._resource: str | None = None
        self._service_name: str | None = None
        self._environment: str | None = None
        self._extra: dict[str, Any] = {}

    def with_correlation_id(self, correlation_id: str) -> ErrorContextBuilder:
        self._correlation_id = correlation_id
        return self

    def with_request_id(self, request_id: str) -> ErrorContextBuilder:
        self._request_id = request_id
        return self

    def with_user_id(self, user_id: str) -> ErrorContextBuilder:
        self._user_id = user_id
        return self

    def with_tenant_id(self, tenant_id: str) -> ErrorContextBuilder:
        self._tenant_id = tenant_id
        return self

    def with_session_id(self, session_id: str) -> ErrorContextBuilder:
        self._session_id = session_id
        return self

    def with_trace_id(self, trace_id: str) -> ErrorContextBuilder:
        self._trace_id = trace_id
        return self

    def with_span_id(self, span_id: str) -> ErrorContextBuilder:
        self._span_id = span_id
        return self

    def with_operation(self, operation: str) -> ErrorContextBuilder:
        self._operation = operation
        return self

    def with_resource(self, resource: str) -> ErrorContextBuilder:
        self._resource = resource
        return self

    def with_service_name(self, service_name: str) -> ErrorContextBuilder:
        self._service_name = service_name
        return self

    def with_environment(self, environment: str) -> ErrorContextBuilder:
        self._environment = environment
        return self

    def with_extra(self, **kwargs: Any) -> ErrorContextBuilder:
        self._extra.update(kwargs)
        return self

    def build(self) -> ErrorContext:
        """Build the ErrorContext instance."""
        return ErrorContext(
            correlation_id=self._correlation_id,
            request_id=self._request_id,
            user_id=self._user_id,
            tenant_id=self._tenant_id,
            session_id=self._session_id,
            trace_id=self._trace_id,
            span_id=self._span_id,
            operation=self._operation,
            resource=self._resource,
            service_name=self._service_name,
            environment=self._environment,
            extra=self._extra,
        )

    def build_and_set(self) -> ErrorContext:
        """Build the context and set it as the current context."""
        ctx = self.build()
        set_error_context(ctx)
        return ctx


# ── Context-Aware Exception Raising ──────────────────────

T = TypeVar("T", bound=SentinelException)


def raise_with_context(
    exc_class: type[T],
    message: str,
    **kwargs: Any,
) -> None:
    """Raise an exception with the current error context.

    Automatically injects the current ErrorContext into the
    exception if not already provided.

    Args:
        exc_class: The exception class to raise.
        message: The error message.
        **kwargs: Additional keyword arguments for the exception.
    """
    if "context" not in kwargs:
        kwargs["context"] = get_error_context()
    raise exc_class(message, **kwargs)
