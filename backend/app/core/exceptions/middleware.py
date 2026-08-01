"""Exception handling middleware for Sentinel SIEM.

Design interfaces for global exception handling middleware.
No FastAPI implementation — only middleware abstractions and
handler interfaces for future integration.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from app.core.exceptions.base import ErrorContext, SentinelException


class ExceptionMiddleware(ABC):
    """Abstract base class for exception handling middleware.

    Middleware intercepts exceptions and transforms them into
    appropriate responses. Implementations should:

    1. Catch exceptions
    2. Log the exception with context
    3. Map to appropriate response format
    4. Add correlation IDs
    5. Emit audit/security logs as needed

    This is a DESIGN ONLY — no framework integration.
    """

    @abstractmethod
    async def handle_exception(
        self,
        exc: Exception,
        context: ErrorContext | None = None,
    ) -> Any:
        """Handle an exception and produce a response.

        Args:
            exc: The exception to handle.
            context: Optional error context.

        Returns:
            The response (format depends on framework).
        """

    @abstractmethod
    def can_handle(self, exc: Exception) -> bool:
        """Determine if this middleware can handle the exception.

        Args:
            exc: The exception to check.

        Returns:
            True if this middleware should handle it.
        """


class GlobalExceptionHandler:
    """Global exception handler for the application.

    Manages a chain of middleware handlers and dispatches
    exceptions to the appropriate handler.

    Example:
        handler = GlobalExceptionHandler()
        handler.addiddleware(RequestLoggingMiddleware())
        handler.addiddleware(ProblemDetailsMiddleware())

        response = await handler.handle(exc, context)
    """

    def __init__(self) -> None:
        self._middleware: list[ExceptionMiddleware] = []

    def add_middleware(self, middleware: ExceptionMiddleware) -> GlobalExceptionHandler:
        """Add a middleware handler.

        Args:
            middleware: The middleware to add.

        Returns:
            self (for chaining).
        """
        self._middleware.append(middleware)
        return self

    async def handle(
        self,
        exc: Exception,
        context: ErrorContext | None = None,
    ) -> Any:
        """Handle an exception using the middleware chain.

        Tries each middleware in order. Returns the first
        successful response.

        Args:
            exc: The exception to handle.
            context: Optional error context.

        Returns:
            The response from the first matching middleware.

        Raises:
            The original exception if no middleware can handle it.
        """
        for mw in self._middleware:
            if mw.can_handle(exc):
                return await mw.handle_exception(exc, context)
        raise exc

    @property
    def middleware_count(self) -> int:
        """Return the number of registered middleware."""
        return len(self._middleware)


# ── Middleware Implementations (Design Only) ──────────────

class RequestLoggingMiddleware(ExceptionMiddleware):
    """EXTENSION POINT — Request logging middleware.

    Not implemented. When integrating:
    1. Log all exceptions with full context
    2. Include correlation IDs in log output
    3. Emit structured log entries
    4. Log request/response timing
    """

    async def handle_exception(
        self,
        exc: Exception,
        context: ErrorContext | None = None,
    ) -> Any:
        raise NotImplementedError("Request logging middleware not yet implemented")

    def can_handle(self, exc: Exception) -> bool:
        return True


class ProblemDetailsMiddleware(ExceptionMiddleware):
    """EXTENSION POINT — RFC 7807 Problem Details middleware.

    Not implemented. When integrating:
    1. Convert exceptions to ProblemDetails responses
    2. Set appropriate HTTP status codes
    3. Include correlation IDs in responses
    4. Filter technical details in production
    """

    def __init__(self, include_details: bool = False) -> None:
        self._include_details = include_details

    async def handle_exception(
        self,
        exc: Exception,
        context: ErrorContext | None = None,
    ) -> Any:
        raise NotImplementedError("Problem Details middleware not yet implemented")

    def can_handle(self, exc: Exception) -> bool:
        return isinstance(exc, SentinelException)


class AuditLoggingMiddleware(ExceptionMiddleware):
    """EXTENSION POINT — Audit logging middleware.

    Not implemented. When integrating:
    1. Log security-relevant exceptions
    2. Emit audit events for compliance
    3. Track user actions and outcomes
    4. Integrate with the logging framework's AuditLogger
    """

    async def handle_exception(
        self,
        exc: Exception,
        context: ErrorContext | None = None,
    ) -> Any:
        raise NotImplementedError("Audit logging middleware not yet implemented")

    def can_handle(self, exc: Exception) -> bool:
        from app.core.exceptions.security import SecurityException
        return isinstance(exc, SecurityException)


class SecurityLoggingMiddleware(ExceptionMiddleware):
    """EXTENSION POINT — Security logging middleware.

    Not implemented. When integrating:
    1. Log authentication/authorization failures
    2. Track suspicious activity
    3. Emit security events
    4. Integrate with the logging framework's SecurityLogger
    """

    async def handle_exception(
        self,
        exc: Exception,
        context: ErrorContext | None = None,
    ) -> Any:
        raise NotImplementedError("Security logging middleware not yet implemented")

    def can_handle(self, exc: Exception) -> bool:
        from app.core.exceptions.security import (
            AuthenticationException,
            AuthorizationException,
            SecurityException,
        )
        return isinstance(exc, (AuthenticationException, AuthorizationException, SecurityException))


class CorrelationIdMiddleware(ExceptionMiddleware):
    """EXTENSION POINT — Correlation ID injection middleware.

    Not implemented. When integrating:
    1. Extract correlation ID from request headers
    2. Bind to logging context
    3. Include in error responses
    4. Propagate across service boundaries
    """

    async def handle_exception(
        self,
        exc: Exception,
        context: ErrorContext | None = None,
    ) -> Any:
        raise NotImplementedError("Correlation ID middleware not yet implemented")

    def can_handle(self, exc: Exception) -> bool:
        return True
