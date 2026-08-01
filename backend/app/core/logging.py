"""Structured logging configuration for Sentinel SIEM.

This module provides the foundation for all logging in the application.
It configures structlog for structured, context-rich logging suitable
for both development debugging and production log aggregation.

Usage:
    from app.core.logging import configure_logging, get_logger

    configure_logging(log_level="INFO", log_format="json")
    logger = get_logger(__name__)
    logger.info("startup_complete", port=8000, workers=4)
"""

from __future__ import annotations

import logging
import sys
from typing import Any

import structlog

_CONFIGURED: bool = False


def _shared_processors() -> list[structlog.types.Processor]:
    """Shared structlog processors for all environments."""
    return [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.UnicodeDecoder(),
    ]


def _add_app_context(
    logger: logging.Logger, method_name: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    """Add application context to every log entry."""
    event_dict["app"] = "sentinel-siem"
    return event_dict


def _development_renderers() -> list[structlog.types.Processor]:
    """Renderers for human-readable development output."""
    return [
        _add_app_context,
        structlog.dev.ConsoleRenderer(colors=sys.stderr.isatty()),
    ]


def _production_renderers() -> list[structlog.types.Processor]:
    """Renderers for machine-parseable JSON output."""
    return [
        _add_app_context,
        structlog.processors.format_exc_info,
        structlog.processors.JSONRenderer(),
    ]


def configure_logging(
    log_level: str = "INFO",
    log_format: str = "json",
    log_file_path: str | None = None,
    log_redact_pii: bool = True,
) -> None:
    """Configure structlog and stdlib logging for the application.

    This function should be called once at application startup.
    Subsequent calls are no-ops.

    Args:
        log_level: The minimum log level (DEBUG, INFO, WARNING, ERROR, CRITICAL).
        log_format: Output format — "json" for production, "console" for development.
        log_file_path: Optional file path for log output. None logs to stderr only.
        log_redact_pii: Whether to redact PII in log output (reserved for future use).
    """
    global _CONFIGURED  # noqa: PLW0603
    if _CONFIGURED:
        return

    _CONFIGURED = True

    numeric_level = getattr(logging, log_level.upper(), logging.INFO)

    shared_processors = _shared_processors()
    if log_format == "console":
        renderers: list[structlog.types.Processor] = (
            shared_processors + _development_renderers()
        )
    else:
        renderers = shared_processors + _production_renderers()

    structlog.configure(
        processors=[
            *shared_processors,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    formatter = structlog.stdlib.ProcessorFormatter(
        processors=renderers,
        foreign_pre_chain=shared_processors,
    )

    handler: logging.StreamHandler[str] = logging.StreamHandler(sys.stderr)
    handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(numeric_level)

    for noisy_library in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(noisy_library).setLevel(logging.WARNING)

    for noisy_library in ("asyncio", "httpcore", "httpx"):
        logging.getLogger(noisy_library).setLevel(logging.WARNING)

    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
    logging.getLogger("celery").setLevel(logging.INFO)

    if log_file_path:
        file_handler = logging.FileHandler(log_file_path)
        file_handler.setFormatter(formatter)
        root_logger.addHandler(file_handler)


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    """Get a bound structlog logger instance.

    Args:
        name: The logger name, typically __name__ of the calling module.

    Returns:
        A structlog BoundLogger instance.
    """
    return structlog.get_logger(name)


def reset_logging() -> None:
    """Reset logging configuration. Used for testing only."""
    global _CONFIGURED  # noqa: PLW0603
    _CONFIGURED = False
    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.setLevel(logging.WARNING)
    structlog.reset_defaults()
