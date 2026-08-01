"""Sentinel SIEM Enterprise Logging & Observability.

Production-grade logging framework providing structured logging,
contextual logging, request correlation, audit logging, security
logging, performance logging, and future telemetry integration.

Quick Start:
    from app.core.logging import configure, get_logger

    # Configure logging at application startup
    configure(log_level="INFO", log_format="json")

    # Get a logger
    logger = get_logger(__name__)

    # Log with context
    logger.info("user_login", user_id="user-123", source_ip="10.0.0.1")

Architecture:
    The logging system is organized into:

    - configuration.py: Logging configuration management
    - constants.py: Custom log levels, context keys, defaults
    - context.py: ContextVar-based context propagation
    - exceptions.py: Logging-specific exception hierarchy
    - factory.py: Dependency-injection-friendly logger factory
    - filters.py: Log filtering (level, module, sampling)
    - formatters.py: Output formatting (JSON, console, compact)
    - handlers.py: Output destinations (console, file, rotating)
    - middleware.py: FastAPI middleware (design only)
    - performance.py: Performance timing and metrics
    - redaction.py: Automatic PII/sensitive data redaction
    - audit.py: Compliance audit event logging
    - security.py: Security event logging

    The package provides three specialized loggers:
    - AuditLogger: Compliance-relevant events (always emitted)
    - SecurityLogger: Security events (always emitted)
    - PerformanceLogger: Timing and metrics

Usage:
    # Configure at startup
    from app.core.logging import configure
    configure(log_level="INFO", log_format="json")

    # Get a logger
    from app.core.logging import get_logger
    logger = get_logger(__name__)
    logger.info("service_started", port=8000)

    # Audit logging
    from app.core.logging import get_audit_logger
    audit = get_audit_logger()
    audit.user_login(user_id="user-123")

    # Security logging
    from app.core.logging import get_security_logger
    security = get_security_logger()
    security.auth_failure(source_ip="10.0.0.1")

    # Performance logging
    from app.core.logging import get_performance_logger
    perf = get_performance_logger()
    with perf.timer("database_query"):
        await db.execute(query)
"""

from __future__ import annotations

from typing import Any

# ── Configuration ──────────────────────────────────────────
from app.core.logging.configuration import (
    LoggingConfiguration,
    configure,
    get_config,
    reset_logging,
)

# ── Constants ──────────────────────────────────────────────
from app.core.logging.constants import (
    ALWAYS_EMIT_LEVELS,
    AUDIT,
    CUSTOM_LEVEL_NAMES,
    SECURITY,
)

# ── Context ────────────────────────────────────────────────
from app.core.logging.context import (
    LoggingContext,
    bind_context,
    clear_context,
    context_processor,
    get_context,
    get_correlation_id,
    get_request_id,
    get_tenant_id,
    get_user_id,
    new_request_context,
)

# ── Exceptions ─────────────────────────────────────────────
from app.core.logging.exceptions import (
    AuditError,
    ConfigurationError,
    ContextError,
    FormatterError,
    HandlerError,
    LoggingError,
    RedactionError,
    SecurityLoggingError,
)

# ── Factory ────────────────────────────────────────────────
from app.core.logging.factory import (
    LoggerFactory,
    get_logger,
    get_logger_factory,
)

# ── Filters ────────────────────────────────────────────────
from app.core.logging.filters import (
    BaseFilter,
    ContextFilter,
    LevelFilter,
    ModuleFilter,
    SamplingFilter,
    SensitiveFieldFilter,
    compose_filters,
)

# ── Formatters ─────────────────────────────────────────────
from app.core.logging.formatters import (
    BaseFormatter,
    CompactFormatter,
    DevelopmentFormatter,
    FormatterFactory,
    ProductionFormatter,
    StructlogFormatter,
)

# ── Handlers ───────────────────────────────────────────────
from app.core.logging.handlers import (
    BaseHandler,
    ConsoleHandler,
    FileHandler,
    HandlerFactory,
    JSONLineHandler,
    RotatingFileHandler,
    TimedRotatingFileHandler,
)

# ── Redaction ──────────────────────────────────────────────
from app.core.logging.redaction import (
    RedactionConfig,
    RedactionEngine,
    configure_redaction,
    get_redaction_engine,
    redaction_processor,
)

# ── Specialized Loggers ───────────────────────────────────
from app.core.logging.audit import (
    AuditEvent,
    AuditLogger,
    AuditOutcome,
    AuditSeverity,
)
from app.core.logging.performance import (
    PerformanceLogger,
    TimingResult,
)
from app.core.logging.security import (
    SecurityEvent,
    SecurityEventType,
    SecurityLogger,
    SecuritySeverity,
)

# ── Middleware (design only) ───────────────────────────────
from app.core.logging.middleware import (
    CorrelationIdMiddleware,
    ErrorLoggingMiddleware,
    RequestLoggingMiddleware,
    TimingMiddleware,
)


# ── Module-level convenience ───────────────────────────────

_audit_logger: AuditLogger | None = None
_security_logger: SecurityLogger | None = None
_performance_logger: PerformanceLogger | None = None


def get_audit_logger(service_name: str = "sentinel-siem") -> AuditLogger:
    """Get the module-level audit logger.

    Args:
        service_name: The service name.

    Returns:
        The AuditLogger instance.
    """
    global _audit_logger  # noqa: PLW0603
    if _audit_logger is None:
        _audit_logger = AuditLogger(service_name=service_name)
    return _audit_logger


def get_security_logger(service_name: str = "sentinel-siem") -> SecurityLogger:
    """Get the module-level security logger.

    Args:
        service_name: The service name.

    Returns:
        The SecurityLogger instance.
    """
    global _security_logger  # noqa: PLW0603
    if _security_logger is None:
        _security_logger = SecurityLogger(service_name=service_name)
    return _security_logger


def get_performance_logger(service_name: str = "sentinel-siem") -> PerformanceLogger:
    """Get the module-level performance logger.

    Args:
        service_name: The service name.

    Returns:
        The PerformanceLogger instance.
    """
    global _performance_logger  # noqa: PLW0603
    if _performance_logger is None:
        _performance_logger = PerformanceLogger(service_name=service_name)
    return _performance_logger


__all__ = [
    # Configuration
    "LoggingConfiguration",
    "configure",
    "get_config",
    "reset_logging",
    # Constants
    "AUDIT",
    "SECURITY",
    "CUSTOM_LEVEL_NAMES",
    "ALWAYS_EMIT_LEVELS",
    # Context
    "LoggingContext",
    "bind_context",
    "clear_context",
    "context_processor",
    "get_context",
    "get_correlation_id",
    "get_request_id",
    "get_tenant_id",
    "get_user_id",
    "new_request_context",
    # Exceptions
    "LoggingError",
    "HandlerError",
    "FormatterError",
    "RedactionError",
    "ContextError",
    "ConfigurationError",
    "AuditError",
    "SecurityLoggingError",
    # Factory
    "LoggerFactory",
    "get_logger",
    "get_logger_factory",
    # Filters
    "BaseFilter",
    "LevelFilter",
    "ModuleFilter",
    "SamplingFilter",
    "SensitiveFieldFilter",
    "ContextFilter",
    "compose_filters",
    # Formatters
    "BaseFormatter",
    "DevelopmentFormatter",
    "ProductionFormatter",
    "CompactFormatter",
    "StructlogFormatter",
    "FormatterFactory",
    # Handlers
    "BaseHandler",
    "ConsoleHandler",
    "FileHandler",
    "RotatingFileHandler",
    "TimedRotatingFileHandler",
    "JSONLineHandler",
    "HandlerFactory",
    # Redaction
    "RedactionConfig",
    "RedactionEngine",
    "configure_redaction",
    "get_redaction_engine",
    "redaction_processor",
    # Audit
    "AuditEvent",
    "AuditLogger",
    "AuditOutcome",
    "AuditSeverity",
    "get_audit_logger",
    # Security
    "SecurityEvent",
    "SecurityEventType",
    "SecurityLogger",
    "SecuritySeverity",
    "get_security_logger",
    # Performance
    "PerformanceLogger",
    "TimingResult",
    "get_performance_logger",
    # Middleware
    "CorrelationIdMiddleware",
    "TimingMiddleware",
    "RequestLoggingMiddleware",
    "ErrorLoggingMiddleware",
]
