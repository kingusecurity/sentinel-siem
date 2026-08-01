"""Logging configuration management for Sentinel SIEM.

Provides a centralized configuration system for the entire logging
infrastructure. Manages structlog setup, handler creation, filter
application, and formatter selection.

Design principles:
- Configuration is the single source of truth
- Configuration is immutable after initialization
- Configuration can be loaded from settings or environment
- Configuration supports environment-specific profiles
- Configuration is testable — reset_logging() restores defaults

Usage:
    from app.core.logging.configuration import LoggingConfiguration, configure

    # Auto-configure from environment
    configure()

    # Or configure explicitly
    config = LoggingConfiguration(
        log_level="INFO",
        log_format="json",
        log_file_path="/var/log/sentinel.log",
    )
    config.apply()
"""

from __future__ import annotations

import logging
import sys
from dataclasses import dataclass, field
from typing import Any

import structlog

from app.core.logging.constants import (
    ALWAYS_EMIT_LEVELS,
    AUDIT,
    CUSTOM_LEVEL_NAMES,
    DEFAULT_LOG_FORMAT,
    DEFAULT_LOG_LEVEL,
    NOISY_LOGGERS,
    SECURITY,
)
from app.core.logging.context import context_processor
from app.core.logging.exceptions import ConfigurationError
from app.core.logging.factory import configure_logger_factory
from app.core.logging.filters import BaseFilter, LevelFilter
from app.core.logging.formatters import (
    CompactFormatter,
    DevelopmentFormatter,
    FormatterFactory,
    ProductionFormatter,
)
from app.core.logging.handlers import (
    BaseHandler,
    ConsoleHandler,
    HandlerFactory,
    RotatingFileHandler,
)
from app.core.logging.redaction import RedactionConfig, configure_redaction, redaction_processor


@dataclass(frozen=True)
class LoggingConfiguration:
    """Immutable logging configuration.

    This dataclass captures the complete logging configuration
    at a point in time. Once applied, it cannot be modified.

    Attributes:
        log_level: Minimum log level (DEBUG, INFO, WARNING, etc.).
        log_format: Output format (json, console, compact).
        log_file_path: Optional file path for log output.
        log_max_bytes: Maximum log file size before rotation.
        log_backup_count: Number of backup log files to keep.
        redact_pii: Whether to redact PII in log output.
        redact_emails: Whether to redact email addresses.
        redact_ip_addresses: Whether to redact IP addresses.
        service_name: The service name for log context.
        service_version: The service version.
        environment: The deployment environment.
        extra_handlers: Additional handlers to configure.
        extra_filters: Additional filters to apply.
        propagate_audit: Whether audit logs propagate to root.
        propagate_security: Whether security logs propagate to root.
    """

    log_level: str = DEFAULT_LOG_LEVEL
    log_format: str = DEFAULT_LOG_FORMAT
    log_file_path: str | None = None
    log_max_bytes: int = 50 * 1024 * 1024  # 50 MB
    log_backup_count: int = 10
    redact_pii: bool = True
    redact_emails: bool = False
    redact_ip_addresses: bool = False
    service_name: str = "sentinel-siem"
    service_version: str = "0.1.0"
    environment: str = "development"
    extra_handlers: list[BaseHandler] = field(default_factory=list)
    extra_filters: list[BaseFilter] = field(default_factory=list)
    propagate_audit: bool = False
    propagate_security: bool = False

    def apply(self) -> None:
        """Apply this configuration to the logging system.

        This method:
        1. Registers custom log levels
        2. Configures structlog
        3. Creates and attaches handlers
        4. Applies filters
        5. Configures the redaction engine
        6. Configures the logger factory
        """
        _apply_configuration(self)


def _register_custom_levels() -> None:
    """Register custom log levels with the logging system."""
    for name, level in CUSTOM_LEVEL_NAMES.items():
        logging.addLevelName(level, name)


def _apply_configuration(config: LoggingConfiguration) -> None:
    """Apply a LoggingConfiguration to the system.

    Args:
        config: The configuration to apply.
    """
    # Register custom levels
    _register_custom_levels()

    # Configure redaction
    redact_config = RedactionConfig(
        enabled=config.redact_pii,
        redact_emails=config.redact_emails,
        redact_ip_addresses=config.redact_ip_addresses,
    )
    configure_redaction(redact_config)

    # Configure the logger factory
    configure_logger_factory(
        service_name=config.service_name,
        service_version=config.service_version,
        environment=config.environment,
    )

    # Build structlog processors
    shared_processors = _build_shared_processors(config)

    # Build renderers based on format
    if config.log_format == "console":
        renderers = _build_console_renderers(config)
    elif config.log_format == "compact":
        renderers = _build_compact_renderers(config)
    else:
        renderers = _build_json_renderers(config)

    # Configure structlog
    structlog.configure(
        processors=[
            *shared_processors,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    # Create formatter
    formatter_factory = FormatterFactory()
    if config.log_format == "console":
        formatter = formatter_factory.create("console")
    elif config.log_format == "compact":
        formatter = formatter_factory.create("compact")
    else:
        formatter = formatter_factory.create("json")

    # Create and attach handlers
    root_logger = logging.getLogger()
    root_logger.handlers.clear()

    # Console handler
    console_handler = ConsoleHandler(
        formatter=formatter,
        level=_parse_level(config.log_level),
    )
    root_logger.addHandler(console_handler)
    root_logger.setLevel(_parse_level(config.log_level))

    # File handler (if configured)
    if config.log_file_path:
        file_handler = RotatingFileHandler(
            filename=config.log_file_path,
            max_bytes=config.log_max_bytes,
            backup_count=config.log_backup_count,
            formatter=formatter,
            level=_parse_level(config.log_level),
        )
        root_logger.addHandler(file_handler)

    # Extra handlers
    for handler in config.extra_handlers:
        root_logger.addHandler(handler)

    # Suppress noisy loggers
    for logger_name, level in NOISY_LOGGERS.items():
        logging.getLogger(logger_name).setLevel(level)

    # Configure audit logger
    audit_logger = logging.getLogger("sentinel.audit")
    audit_logger.handlers.clear()
    audit_handler = ConsoleHandler(
        formatter=formatter,
        level=AUDIT,
    )
    audit_logger.addHandler(audit_handler)
    audit_logger.setLevel(AUDIT)
    audit_logger.propagate = config.propagate_audit

    # Configure security logger
    security_logger = logging.getLogger("sentinel.security")
    security_logger.handlers.clear()
    security_handler = ConsoleHandler(
        formatter=formatter,
        level=SECURITY,
    )
    security_logger.addHandler(security_handler)
    security_logger.setLevel(SECURITY)
    security_logger.propagate = config.propagate_security

    # Configure performance logger
    perf_logger = logging.getLogger("sentinel.performance")
    perf_logger.handlers.clear()
    perf_handler = ConsoleHandler(
        formatter=formatter,
        level=logging.INFO,
    )
    perf_logger.addHandler(perf_handler)
    perf_logger.setLevel(logging.INFO)
    perf_logger.propagate = False


def _build_shared_processors(
    config: LoggingConfiguration,
) -> list[structlog.types.Processor]:
    """Build the shared structlog processor chain.

    Args:
        config: The logging configuration.

    Returns:
        List of structlog processors.
    """
    processors: list[structlog.types.Processor] = [
        structlog.contextvars.merge_contextvars,
        context_processor,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.UnicodeDecoder(),
    ]

    # Add redaction processor if enabled
    if config.redact_pii:
        processors.append(redaction_processor)

    return processors


def _build_json_renderers(
    config: LoggingConfiguration,
) -> list[structlog.types.Processor]:
    """Build JSON renderers for production output."""
    return [
        structlog.processors.format_exc_info,
        structlog.processors.JSONRenderer(),
    ]


def _build_console_renderers(
    config: LoggingConfiguration,
) -> list[structlog.types.Processor]:
    """Build console renderers for development output."""
    return [
        structlog.dev.ConsoleRenderer(colors=sys.stderr.isatty()),
    ]


def _build_compact_renderers(
    config: LoggingConfiguration,
) -> list[structlog.types.Processor]:
    """Build compact renderers for high-volume output."""
    return [
        structlog.processors.format_exc_info,
        structlog.processors.JSONRenderer(),
    ]


def _parse_level(level: str) -> int:
    """Parse a log level string to its numeric value.

    Args:
        level: The log level name.

    Returns:
        The numeric log level.

    Raises:
        ConfigurationError: If the level is not recognized.
    """
    # Check custom levels first
    custom = CUSTOM_LEVEL_NAMES.get(level.upper())
    if custom is not None:
        return custom

    # Check standard levels
    standard = getattr(logging, level.upper(), None)
    if standard is not None:
        return standard

    raise ConfigurationError(
        f"Invalid log level: '{level}'. "
        f"Valid levels: DEBUG, INFO, WARNING, ERROR, CRITICAL, AUDIT, SECURITY"
    )


# ── Module-level API ──────────────────────────────────────

_configured: bool = False


def configure(
    log_level: str = DEFAULT_LOG_LEVEL,
    log_format: str = DEFAULT_LOG_FORMAT,
    log_file_path: str | None = None,
    redact_pii: bool = True,
    environment: str = "development",
    **kwargs: Any,
) -> None:
    """Configure the logging system.

    This is the primary entry point for logging configuration.
    It should be called once at application startup.

    Subsequent calls are no-ops unless force=True is passed
    via kwargs.

    Args:
        log_level: Minimum log level.
        log_format: Output format (json, console, compact).
        log_file_path: Optional file path for log output.
        redact_pii: Whether to redact PII.
        environment: The deployment environment.
        **kwargs: Additional configuration options.
    """
    global _configured  # noqa: PLW0603

    if _configured and not kwargs.get("force"):
        return

    _configured = True

    config = LoggingConfiguration(
        log_level=log_level,
        log_format=log_format,
        log_file_path=log_file_path,
        redact_pii=redact_pii,
        environment=environment,
        **{k: v for k, v in kwargs.items() if k != "force"},
    )
    config.apply()


def reset_logging() -> None:
    """Reset the logging system to defaults.

    Used for testing only. Clears all handlers and resets
    the configured flag.
    """
    global _configured  # noqa: PLW0603
    _configured = False

    # Reset root logger
    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.setLevel(logging.WARNING)

    # Reset custom loggers
    for name in ("sentinel.audit", "sentinel.security", "sentinel.performance"):
        logger = logging.getLogger(name)
        logger.handlers.clear()
        logger.setLevel(logging.WARNING)
        logger.propagate = True

    # Reset structlog
    structlog.reset_defaults()


def get_config() -> LoggingConfiguration:
    """Get the current logging configuration.

    Returns:
        A LoggingConfiguration representing the current state.
    """
    root = logging.getLogger()
    level = logging.getLevelName(root.level)

    return LoggingConfiguration(
        log_level=level if isinstance(level, str) else "INFO",
        log_format="json",  # Default assumption
    )
