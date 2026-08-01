"""Logger factory for Sentinel SIEM.

Provides a dependency-injection-friendly factory for creating
and configuring loggers. Supports both structlog and stdlib loggers.

Design principles:
- Factory is the single entry point for logger creation
- Loggers are created with appropriate context automatically
- Factory is configurable and testable
- Supports logger hierarchies and named loggers
- Avoids global mutable state where possible

Usage:
    from app.core.logging.factory import LoggerFactory

    # Create a factory with default configuration
    factory = LoggerFactory()

    # Get a named logger
    logger = factory.get_logger("my_module")

    # Get a logger with bound context
    logger = factory.get_logger("my_module", user_id="user-123")
"""

from __future__ import annotations

import structlog
from typing import Any

from app.core.logging.context import LoggingContext


class LoggerFactory:
    """Factory for creating and configuring loggers.

    This factory provides a clean API for obtaining loggers with
    appropriate configuration and context. It supports both
    structlog BoundLogger instances and stdlib Logger instances.

    The factory is designed to be used as a dependency in
    FastAPI and other DI frameworks:

        @app.get("/endpoint")
        async def endpoint(logger: structlog.stdlib.BoundLogger = Depends(factory)):
            logger.info("endpoint_called")

    Example:
        factory = LoggerFactory(service_name="my-service")

        # Simple named logger
        logger = factory.get_logger("database")

        # Logger with initial context
        logger = factory.get_logger("api", correlation_id="abc-123")
    """

    def __init__(
        self,
        service_name: str = "sentinel-siem",
        service_version: str = "0.1.0",
        default_context: dict[str, Any] | None = None,
    ) -> None:
        """Initialize the logger factory.

        Args:
            service_name: The service name to include in all loggers.
            service_version: The service version.
            default_context: Default context values for all loggers.
        """
        self._service_name = service_name
        self._service_version = service_version
        self._default_context = default_context or {}

    def get_logger(
        self,
        name: str | None = None,
        **bound_context: Any,
    ) -> structlog.stdlib.BoundLogger:
        """Get a structlog BoundLogger instance.

        Args:
            name: The logger name (typically __name__).
            **bound_context: Additional context to bind to the logger.

        Returns:
            A BoundLogger with context bound.
        """
        logger = structlog.get_logger(name)

        # Bind service identity
        context = {
            "service_name": self._service_name,
            "service_version": self._service_version,
            **self._default_context,
            **bound_context,
        }

        return logger.bind(**context)

    def get_stdlib_logger(
        self,
        name: str | None = None,
        **bound_context: Any,
    ) -> structlog.stdlib.BoundLogger:
        """Get a stdlib-compatible BoundLogger.

        This is an alias for get_logger — structlog's BoundLogger
        is already compatible with stdlib.

        Args:
            name: The logger name.
            **bound_context: Additional context to bind.

        Returns:
            A BoundLogger instance.
        """
        return self.get_logger(name, **bound_context)

    def with_context(self, **context: Any) -> LoggerFactory:
        """Create a new factory with additional default context.

        Returns a new LoggerFactory instance with the specified
        context merged into the default context.

        Args:
            **context: Additional default context values.

        Returns:
            A new LoggerFactory instance.
        """
        merged_context = {**self._default_context, **context}
        return LoggerFactory(
            service_name=self._service_name,
            service_version=self._service_version,
            default_context=merged_context,
        )

    def from_logging_context(
        self,
        ctx: LoggingContext,
        name: str | None = None,
    ) -> structlog.stdlib.BoundLogger:
        """Create a logger from a LoggingContext.

        Useful for creating loggers that carry the full request
        context (correlation ID, request ID, user ID, etc.).

        Args:
            ctx: The LoggingContext to extract values from.
            name: The logger name.

        Returns:
            A BoundLogger with context from the LoggingContext.
        """
        return self.get_logger(name, **ctx.to_dict())

    @property
    def service_name(self) -> str:
        """Return the service name."""
        return self._service_name

    @property
    def service_version(self) -> str:
        """Return the service version."""
        return self._service_version


# ── Module-level convenience ──────────────────────────────

_default_factory: LoggerFactory | None = None


def get_logger_factory() -> LoggerFactory:
    """Get the module-level logger factory.

    Returns:
        The default LoggerFactory instance.
    """
    global _default_factory  # noqa: PLW0603
    if _default_factory is None:
        _default_factory = LoggerFactory()
    return _default_factory


def configure_logger_factory(
    service_name: str = "sentinel-siem",
    service_version: str = "0.1.0",
    **default_context: Any,
) -> LoggerFactory:
    """Configure the module-level logger factory.

    Args:
        service_name: The service name.
        service_version: The service version.
        **default_context: Default context values.

    Returns:
        The configured LoggerFactory instance.
    """
    global _default_factory  # noqa: PLW0603
    _default_factory = LoggerFactory(
        service_name=service_name,
        service_version=service_version,
        default_context=default_context,
    )
    return _default_factory


def get_logger(
    name: str | None = None,
    **bound_context: Any,
) -> structlog.stdlib.BoundLogger:
    """Module-level convenience function for getting a logger.

    Delegates to the module-level LoggerFactory.

    Args:
        name: The logger name.
        **bound_context: Additional context to bind.

    Returns:
        A BoundLogger instance.
    """
    return get_logger_factory().get_logger(name, **bound_context)
