"""Infrastructure exceptions for Sentinel SIEM.

Exceptions representing infrastructure-level failures: database,
network, file system, cache, and external system errors. These
are raised by infrastructure adapters and represent technical
failures that the application must handle gracefully.
"""

from __future__ import annotations

from typing import Any

from app.core.exceptions.base import ErrorContext, SentinelException
from app.core.exceptions.constants import Category, Severity


class InfrastructureException(SentinelException):
    """Base class for all infrastructure exceptions.

    Infrastructure exceptions represent technical failures in
    databases, networks, file systems, caches, and external systems.
    """

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        user_message: str | None = None,
        severity: str = Severity.HIGH,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            user_message=user_message,
            severity=severity,
            category=Category.INFRASTRUCTURE,
            context=context,
            cause=cause,
            **kwargs,
        )


# ── Database Exceptions ──────────────────────────────────

class DatabaseException(InfrastructureException):
    """Base class for database exceptions."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            severity=Severity.HIGH,
            category=Category.DATABASE,
            context=context,
            cause=cause,
            **kwargs,
        )


class DatabaseConnectionError(DatabaseException):
    """Raised when a database connection fails."""

    def __init__(
        self,
        database: str = "default",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._database = database
        super().__init__(
            f"Failed to connect to database '{database}'",
            error_code="DB-001",
            user_message=user_message or "The database is temporarily unavailable.",
            context=context,
            cause=cause,
            retryable=True,
            http_status=503,
            **kwargs,
        )

    @property
    def database(self) -> str:
        return self._database


class DatabaseQueryError(DatabaseException):
    """Raised when a database query fails."""

    def __init__(
        self,
        query_name: str = "",
        reason: str = "",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._query_name = query_name
        message = "Database query failed"
        if query_name:
            message += f" ({query_name})"
        if reason:
            message += f": {reason}"
        super().__init__(
            message,
            error_code="DB-002",
            user_message=user_message or "A database error occurred.",
            context=context,
            cause=cause,
            retryable=True,
            **kwargs,
        )

    @property
    def query_name(self) -> str:
        return self._query_name


class DatabaseConstraintError(DatabaseException):
    """Raised when a database constraint is violated."""

    def __init__(
        self,
        constraint: str = "",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._constraint = constraint
        message = "Database constraint violated"
        if constraint:
            message += f": {constraint}"
        super().__init__(
            message,
            error_code="DB-003",
            user_message=user_message or "The operation violates a data constraint.",
            severity=Severity.MEDIUM,
            context=context,
            cause=cause,
            retryable=False,
            http_status=409,
            **kwargs,
        )

    @property
    def constraint(self) -> str:
        return self._constraint


class DatabaseTimeoutError(DatabaseException):
    """Raised when a database operation times out."""

    def __init__(
        self,
        operation: str = "",
        timeout_seconds: float | None = None,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._operation = operation
        self._timeout_seconds = timeout_seconds
        message = "Database operation timed out"
        if operation:
            message += f" ({operation})"
        if timeout_seconds:
            message += f" after {timeout_seconds}s"
        super().__init__(
            message,
            error_code="DB-004",
            user_message=user_message or "The database is experiencing high load.",
            context=context,
            cause=cause,
            retryable=True,
            http_status=504,
            **kwargs,
        )

    @property
    def timeout_seconds(self) -> float | None:
        return self._timeout_seconds


# ── Network Exceptions ───────────────────────────────────

class NetworkException(InfrastructureException):
    """Base class for network exceptions."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            category=Category.NETWORK,
            context=context,
            cause=cause,
            **kwargs,
        )


class ConnectionError(NetworkException):
    """Raised when a network connection fails."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._host = host
        self._port = port
        target = host if not port else f"{host}:{port}"
        super().__init__(
            f"Connection refused: {target}",
            error_code="NET-001",
            user_message=user_message or "Unable to connect to the service.",
            context=context,
            cause=cause,
            retryable=True,
            http_status=502,
            **kwargs,
        )

    @property
    def host(self) -> str:
        return self._host

    @property
    def port(self) -> int | None:
        return self._port


class NetworkTimeoutError(NetworkException):
    """Raised when a network operation times out."""

    def __init__(
        self,
        host: str = "",
        operation: str = "",
        timeout_seconds: float | None = None,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._host = host
        self._timeout_seconds = timeout_seconds
        message = "Network timeout"
        if host:
            message += f" connecting to {host}"
        if operation:
            message += f" during {operation}"
        if timeout_seconds:
            message += f" after {timeout_seconds}s"
        super().__init__(
            message,
            error_code="NET-002",
            user_message=user_message or "The network request timed out.",
            context=context,
            cause=cause,
            retryable=True,
            http_status=504,
            **kwargs,
        )

    @property
    def timeout_seconds(self) -> float | None:
        return self._timeout_seconds


class DNSError(NetworkException):
    """Raised when DNS resolution fails."""

    def __init__(
        self,
        hostname: str,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._hostname = hostname
        super().__init__(
            f"DNS resolution failed for '{hostname}'",
            error_code="NET-003",
            user_message=user_message or "Unable to resolve the service address.",
            context=context,
            cause=cause,
            retryable=True,
            http_status=502,
            **kwargs,
        )

    @property
    def hostname(self) -> str:
        return self._hostname


class SSLError(NetworkException):
    """Raised when an SSL/TLS error occurs."""

    def __init__(
        self,
        message: str = "SSL/TLS handshake failed",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            message,
            error_code="NET-004",
            user_message=user_message or "A secure connection could not be established.",
            severity=Severity.CRITICAL,
            context=context,
            cause=cause,
            retryable=False,
            http_status=502,
            **kwargs,
        )


# ── File System Exceptions ───────────────────────────────

class FileSystemException(InfrastructureException):
    """Base class for file system exceptions."""

    def __init__(
        self,
        message: str,
        *,
        file_path: str | None = None,
        error_code: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._file_path = file_path
        super().__init__(
            message,
            error_code=error_code,
            context=context,
            cause=cause,
            **kwargs,
        )

    @property
    def file_path(self) -> str | None:
        return self._file_path


class FileNotFoundError(FileSystemException):
    """Raised when a required file is not found."""

    def __init__(
        self,
        file_path: str,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            f"File not found: {file_path}",
            file_path=file_path,
            error_code="INF-001",
            user_message=user_message or "The requested file was not found.",
            severity=Severity.MEDIUM,
            context=context,
            retryable=False,
            http_status=404,
            **kwargs,
        )


class FileAccessError(FileSystemException):
    """Raised when a file cannot be read or written."""

    def __init__(
        self,
        file_path: str,
        operation: str = "access",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            f"Cannot {operation} file: {file_path}",
            file_path=file_path,
            error_code="INF-002",
            user_message=user_message or "The file cannot be accessed.",
            context=context,
            cause=cause,
            retryable=False,
            http_status=500,
            **kwargs,
        )


# ── Cache Exceptions ─────────────────────────────────────

class CacheException(InfrastructureException):
    """Base class for cache exceptions."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            context=context,
            cause=cause,
            **kwargs,
        )


class CacheConnectionError(CacheException):
    """Raised when a cache connection fails."""

    def __init__(
        self,
        cache_name: str = "default",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._cache_name = cache_name
        super().__init__(
            f"Cache connection failed: {cache_name}",
            error_code="INF-003",
            user_message=user_message or "Cache service is unavailable.",
            context=context,
            cause=cause,
            retryable=True,
            http_status=503,
            **kwargs,
        )

    @property
    def cache_name(self) -> str:
        return self._cache_name


class CacheOperationError(CacheException):
    """Raised when a cache operation fails."""

    def __init__(
        self,
        operation: str,
        key: str = "",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._operation = operation
        self._key = key
        message = f"Cache {operation} failed"
        if key:
            message += f" for key '{key}'"
        super().__init__(
            message,
            error_code="INF-004",
            user_message=user_message or "A cache error occurred.",
            context=context,
            cause=cause,
            retryable=True,
            **kwargs,
        )

    @property
    def key(self) -> str:
        return self._key


# ── Serialization Exceptions ─────────────────────────────

class SerializationException(InfrastructureException):
    """Raised when serialization or deserialization fails."""

    def __init__(
        self,
        format: str,
        reason: str = "",
        *,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._format = format
        message = f"Serialization failed for format '{format}'"
        if reason:
            message += f": {reason}"
        super().__init__(
            message,
            error_code="INF-005",
            severity=Severity.MEDIUM,
            context=context,
            cause=cause,
            retryable=False,
            **kwargs,
        )

    @property
    def format(self) -> str:
        return self._format
