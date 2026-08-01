"""Exception mapper for Sentinel SIEM.

Maps standard Python exceptions and third-party library exceptions
to enterprise exception types. Provides a clean separation between
external exceptions and the platform's exception hierarchy.

Usage:
    from app.core.exceptions.mapper import ExceptionMapper

    mapper = ExceptionMapper()
    enterprise_exc = mapper.map_exception(ValueError("invalid input"))
"""

from __future__ import annotations

import json
import logging
from typing import Any, Callable

from app.core.exceptions.base import ErrorContext, SentinelException
from app.core.exceptions.configuration import ConfigurationValueError
from app.core.exceptions.infrastructure import (
    CacheConnectionError,
    CacheOperationError,
    ConnectionError,
    DatabaseConnectionError,
    DatabaseQueryError,
    DatabaseTimeoutError,
    FileNotFoundError,
    NetworkTimeoutError,
    SerializationException,
    SSLError,
)
from app.core.exceptions.application import (
    ExternalServiceError,
    RateLimitExceededError,
    ServiceTimeoutError,
)
from app.core.exceptions.validation import (
    FieldFormatError,
    FieldLengthError,
    FieldRangeError,
    ValidationException,
)


# Type alias for mapper functions
MapperFunc = Callable[[Exception, ErrorContext | None], SentinelException | None]


class ExceptionMapper:
    """Maps external exceptions to enterprise exceptions.

    The mapper maintains a registry of mapping functions, one per
    exception type. When mapping an exception, it walks the MRO
    to find the most specific mapper.

    Example:
        mapper = ExceptionMapper()

        try:
            await db.execute(query)
        except Exception as e:
            raise mapper.map_exception(e) from e
    """

    def __init__(self) -> None:
        """Initialize the mapper with default mappings."""
        self._mappers: dict[type, MapperFunc] = {}
        self._register_defaults()

    def _register_defaults(self) -> None:
        """Register default exception mappings."""
        # Python built-in exceptions
        self.register(ValueError, self._map_value_error)
        self.register(TypeError, self._map_type_error)
        self.register(TimeoutError, self._map_timeout_error)
        self.register(ConnectionError, self._map_connection_error)
        self.register(PermissionError, self._map_permission_error)
        self.register(FileNotFoundError, self._map_file_not_found)
        self.register(OSError, self._map_os_error)
        self.register(UnicodeDecodeError, self._map_unicode_error)
        self.register(json.JSONDecodeError, self._map_json_error)

        # Serialization
        self.register(
            (ValueError, TypeError),
            self._map_serialization_error,
            priority=1,
        )

    def register(
        self,
        exception_type: type | tuple[type, ...],
        mapper_func: MapperFunc,
        priority: int = 0,
    ) -> None:
        """Register a mapper function for an exception type.

        Args:
            exception_type: The exception type(s) to map.
            mapper_func: The mapping function.
            priority: Higher priority overrides lower (for same type).
        """
        if isinstance(exception_type, tuple):
            for exc_type in exception_type:
                self._mappers[exc_type] = mapper_func
        else:
            self._mappers[exception_type] = mapper_func

    def map_exception(
        self,
        exc: Exception,
        context: ErrorContext | None = None,
    ) -> SentinelException:
        """Map an external exception to an enterprise exception.

        Walks the exception's MRO to find the most specific mapper.

        Args:
            exc: The exception to map.
            context: Optional error context.

        Returns:
            The mapped enterprise exception.
        """
        # Try exact type match first
        for exc_type in type(exc).__mro__:
            mapper = self._mappers.get(exc_type)
            if mapper is not None:
                result = mapper(exc, context)
                if result is not None:
                    return result

        # Fallback: wrap as generic infrastructure exception
        return self._map_generic(exc, context)

    def _map_value_error(
        self, exc: ValueError, context: ErrorContext | None
    ) -> SentinelException:
        """Map ValueError to validation or configuration error."""
        msg = str(exc).lower()
        if any(kw in msg for kw in ("config", "setting", "env")):
            return ConfigurationValueError(
                config_key="unknown",
                reason=str(exc),
                context=context,
                cause=exc,
            )
        return FieldFormatError(
            field_name="unknown",
            expected_format="valid value",
            context=context,
            cause=exc,
        )

    def _map_type_error(
        self, exc: TypeError, context: ErrorContext | None
    ) -> SentinelException:
        """Map TypeError to validation error."""
        return ValidationException(
            str(exc),
            context=context,
            cause=exc,
        )

    def _map_timeout_error(
        self, exc: TimeoutError, context: ErrorContext | None
    ) -> SentinelException:
        """Map TimeoutError to appropriate timeout exception."""
        return ServiceTimeoutError(
            service_name="unknown",
            context=context,
            cause=exc,
        )

    def _map_connection_error(
        self, exc: ConnectionError, context: ErrorContext | None
    ) -> SentinelException:
        """Map ConnectionError to network exception."""
        return ConnectionError(
            host="unknown",
            context=context,
            cause=exc,
        )

    def _map_permission_error(
        self, exc: PermissionError, context: ErrorContext | None
    ) -> SentinelException:
        """Map PermissionError to file access error."""
        from app.core.exceptions.infrastructure import FileAccessError
        return FileAccessError(
            file_path=str(exc) if exc.args else "unknown",
            operation="access",
            context=context,
            cause=exc,
        )

    def _map_file_not_found(
        self, exc: FileNotFoundError, context: ErrorContext | None
    ) -> SentinelException:
        """Map FileNotFoundError to file system exception."""
        path = exc.args[0] if exc.args else "unknown"
        return FileNotFoundError(
            file_path=path,
            context=context,
            cause=exc,
        )

    def _map_os_error(
        self, exc: OSError, context: ErrorContext | None
    ) -> SentinelException:
        """Map OSError to infrastructure exception."""
        from app.core.exceptions.infrastructure import FileSystemException
        return FileSystemException(
            str(exc),
            context=context,
            cause=exc,
        )

    def _map_unicode_error(
        self, exc: UnicodeDecodeError, context: ErrorContext | None
    ) -> SentinelException:
        """Map UnicodeDecodeError to serialization error."""
        return SerializationException(
            format="text",
            reason=str(exc),
            context=context,
            cause=exc,
        )

    def _map_json_error(
        self, exc: json.JSONDecodeError, context: ErrorContext | None
    ) -> SentinelException:
        """Map JSONDecodeError to serialization error."""
        return SerializationException(
            format="json",
            reason=str(exc),
            context=context,
            cause=exc,
        )

    def _map_serialization_error(
        self, exc: Exception, context: ErrorContext | None
    ) -> SentinelException:
        """Map generic serialization errors."""
        return SerializationException(
            format="unknown",
            reason=str(exc),
            context=context,
            cause=exc,
        )

    def _map_generic(
        self, exc: Exception, context: ErrorContext | None
    ) -> SentinelException:
        """Fallback mapping for unmapped exceptions."""
        from app.core.exceptions.application import OperationFailedError
        return OperationFailedError(
            operation="unknown",
            reason=str(exc),
            context=context,
            cause=exc,
        )


# ── Module-level convenience ──────────────────────────────

_default_mapper: ExceptionMapper | None = None


def get_exception_mapper() -> ExceptionMapper:
    """Get the module-level exception mapper.

    Returns:
        The default ExceptionMapper instance.
    """
    global _default_mapper  # noqa: PLW0603
    if _default_mapper is None:
        _default_mapper = ExceptionMapper()
    return _default_mapper


def map_exception(
    exc: Exception,
    context: ErrorContext | None = None,
) -> SentinelException:
    """Map an exception using the default mapper.

    Args:
        exc: The exception to map.
        context: Optional error context.

    Returns:
        The mapped enterprise exception.
    """
    return get_exception_mapper().map_exception(exc, context)
