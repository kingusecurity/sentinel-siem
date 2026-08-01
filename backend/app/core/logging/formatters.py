"""Log formatters for Sentinel SIEM.

Provides multiple formatting strategies for different environments:
- DevelopmentFormatter: Human-readable, colorized console output
- ProductionFormatter: Machine-parseable JSON output
- CompactFormatter: Single-line, space-efficient output
- FormatterFactory: Creates formatters from configuration

Design principles:
- Formatters are stateless — no side effects
- Formatters handle exception formatting internally
- Custom formatters can be registered via the factory
- All formatters produce valid JSON when used in production

Usage:
    from app.core.logging.formatters import FormatterFactory

    factory = FormatterFactory()
    formatter = factory.create("json")
"""

from __future__ import annotations

import json
import logging
import sys
import traceback
from datetime import datetime, timezone
from typing import Any

from app.core.logging.constants import (
    AUDIT,
    SECURITY,
    CUSTOM_LEVEL_NAMES,
)


class BaseFormatter(logging.Formatter):
    """Base class for all Sentinel SIEM formatters.

    Provides common formatting logic shared across all
    formatter implementations.
    """

    # Level name mapping for custom levels
    _LEVEL_NAMES: dict[int, str] = {
        **logging._nameToLevel,  # noqa: SLF001
        **{v: k for k, v in CUSTOM_LEVEL_NAMES.items()},
    }

    def format_level(self, level: int) -> str:
        """Format a numeric log level to its string name.

        Args:
            level: The numeric log level.

        Returns:
            The level name string.
        """
        return self._LEVEL_NAMES.get(level, f"LEVEL_{level}")

    def format_exception(self, record: logging.LogRecord) -> str | None:
        """Format exception information if present.

        Args:
            record: The log record.

        Returns:
            Formatted exception string, or None.
        """
        if record.exc_info and record.exc_info[0] is not None:
            return "".join(traceback.format_exception(*record.exc_info))
        if record.exc_text:
            return record.exc_text
        if record.stack_info:
            return record.stack_info
        return None

    def format_time(self, record: logging.LogRecord) -> str:
        """Format the log record timestamp.

        Args:
            record: The log record.

        Returns:
            ISO 8601 formatted timestamp string.
        """
        dt = datetime.fromtimestamp(record.created, tz=timezone.utc)
        return dt.isoformat()

    def extra_fields(self, record: logging.LogRecord) -> dict[str, Any]:
        """Extract extra fields from a log record.

        Log records created by structlog include extra fields
        via the `args` attribute or `__dict__`.

        Args:
            record: The log record.

        Returns:
            Dictionary of extra fields.
        """
        extra: dict[str, Any] = {}

        # structlog stores extra fields in the record's __dict__
        # that are not standard LogRecord attributes
        standard_attrs = {
            "name", "msg", "args", "created", "relativeCreated",
            "exc_info", "exc_text", "stack_info", "lineno", "funcName",
            "pathname", "filename", "module", "levelname", "levelno",
            "msecs", "thread", "threadName", "processName", "process",
            "taskName", "message", "task", "asctime",
        }

        for key, value in record.__dict__.items():
            if key not in standard_attrs and not key.startswith("_"):
                extra[key] = value

        return extra


class DevelopmentFormatter(BaseFormatter):
    """Human-readable formatter for development environments.

    Produces colorized output suitable for terminal viewing.
    Includes timestamps, log levels, logger names, and
    human-readable exception formatting.
    """

    # ANSI color codes
    COLORS = {
        "DEBUG": "\033[36m",      # Cyan
        "INFO": "\033[32m",       # Green
        "WARNING": "\033[33m",    # Yellow
        "ERROR": "\033[31m",      # Red
        "CRITICAL": "\033[35m",   # Magenta
        "AUDIT": "\033[34m",      # Blue
        "SECURITY": "\033[91m",   # Bright Red
    }
    RESET = "\033[0m"

    def __init__(self, use_colors: bool | None = None) -> None:
        """Initialize the development formatter.

        Args:
            use_colors: Whether to use ANSI colors. Auto-detects if None.
        """
        super().__init__()
        if use_colors is None:
            self.use_colors = hasattr(sys.stderr, "isatty") and sys.stderr.isatty()
        else:
            self.use_colors = use_colors

    def format(self, record: logging.LogRecord) -> str:
        """Format a log record for development output."""
        level_name = self.format_level(record.levelno)
        timestamp = self.format_time(record)
        logger_name = record.name or "root"
        message = record.getMessage()

        # Build the base log line
        if self.use_colors:
            color = self.COLORS.get(level_name, "")
            level_str = f"{color}{level_name:<10}{self.RESET}"
        else:
            level_str = f"{level_name:<10}"

        parts = [
            f"{timestamp}  ",
            f"{level_str}  ",
            f"[{logger_name}]  ",
            message,
        ]

        # Add extra fields
        extra = self.extra_fields(record)
        if extra:
            # Filter out context fields that are already in the message
            context_keys = {
                "correlation_id", "request_id", "service_name",
                "service_version",
            }
            display_extra = {
                k: v for k, v in extra.items()
                if k not in context_keys
            }
            if display_extra:
                extra_str = "  ".join(
                    f"{k}={v}" for k, v in display_extra.items()
                )
                parts.append(f"  |  {extra_str}")

        # Add exception info
        exception = self.format_exception(record)
        if exception:
            parts.append(f"\n{exception}")

        return "".join(parts)


class ProductionFormatter(BaseFormatter):
    """Machine-parseable JSON formatter for production.

    Produces a single JSON object per log line, suitable for
    log aggregation systems (ELK, Loki, CloudWatch, etc.).
    """

    def format(self, record: logging.LogRecord) -> str:
        """Format a log record as a JSON object."""
        log_entry: dict[str, Any] = {
            "timestamp": self.format_time(record),
            "level": self.format_level(record.levelno),
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
            "thread_id": record.thread,
            "process_id": record.process,
        }

        # Merge extra fields
        extra = self.extra_fields(record)
        log_entry.update(extra)

        # Add exception info
        exception = self.format_exception(record)
        if exception:
            log_entry["exception"] = {
                "type": (
                    record.exc_info[0].__name__
                    if record.exc_info and record.exc_info[0]
                    else None
                ),
                "message": str(record.exc_info[1])
                if record.exc_info and record.exc_info[1]
                else None,
                "traceback": exception,
            }

        return json.dumps(log_entry, default=str, ensure_ascii=False)


class CompactFormatter(BaseFormatter):
    """Space-efficient formatter for high-volume logging.

    Produces minimal single-line output optimized for
    throughput and storage efficiency.
    """

    def format(self, record: logging.LogRecord) -> str:
        """Format a log record in compact format."""
        level_name = self.format_level(record.levelno)
        timestamp = self.format_time(record)
        message = record.getMessage()

        parts = [
            timestamp,
            level_name[0],  # Single-letter level
            record.name,
            message,
        ]

        extra = self.extra_fields(record)
        if extra:
            parts.append(json.dumps(extra, default=str, ensure_ascii=False))

        exception = self.format_exception(record)
        if exception:
            # Compact: just the exception type and message
            parts.append(f"E:{exception.splitlines()[-1]}")

        return " | ".join(parts)


class StructlogFormatter(BaseFormatter):
    """Formatter for structlog integration.

    Works with structlog's ProcessorFormatter to produce
    formatted output from structlog event dictionaries.
    """

    def __init__(self, json_mode: bool = True) -> None:
        """Initialize the structlog formatter.

        Args:
            json_mode: If True, output JSON. If False, output console.
        """
        super().__init__()
        self.json_mode = json_mode

    def format(self, record: logging.LogRecord) -> str:
        """Format a structlog record."""
        if self.json_mode:
            formatter = ProductionFormatter()
        else:
            formatter = DevelopmentFormatter()
        return formatter.format(record)


# ── Formatter Factory ─────────────────────────────────────

class FormatterFactory:
    """Factory for creating log formatters.

    Supports registration of custom formatters and provides
    a clean API for creating formatters from configuration.

    Example:
        factory = FormatterFactory()
        formatter = factory.create("json")

        # Register a custom formatter
        factory.register("custom", MyFormatter)
    """

    _registry: dict[str, type[BaseFormatter]] = {
        "json": ProductionFormatter,
        "console": DevelopmentFormatter,
        "compact": CompactFormatter,
        "structlog_json": StructlogFormatter,
    }

    def create(
        self,
        format_name: str = "json",
        **kwargs: Any,
    ) -> BaseFormatter:
        """Create a formatter by name.

        Args:
            format_name: The formatter name (json, console, compact).
            **kwargs: Additional keyword arguments for the formatter.

        Returns:
            A BaseFormatter instance.

        Raises:
            ValueError: If the format name is not registered.
        """
        formatter_cls = self._registry.get(format_name)
        if formatter_cls is None:
            available = ", ".join(sorted(self._registry.keys()))
            raise ValueError(
                f"Unknown formatter '{format_name}'. "
                f"Available: {available}"
            )
        return formatter_cls(**kwargs)

    def register(
        self,
        name: str,
        formatter_cls: type[BaseFormatter],
    ) -> None:
        """Register a custom formatter.

        Args:
            name: The name to register the formatter under.
            formatter_cls: The formatter class.

        Raises:
            TypeError: If formatter_cls is not a BaseFormatter subclass.
        """
        if not (
            isinstance(formatter_cls, type)
            and issubclass(formatter_cls, BaseFormatter)
        ):
            raise TypeError(
                f"formatter_cls must be a BaseFormatter subclass, "
                f"got {formatter_cls}"
            )
        self._registry[name] = formatter_cls

    @property
    def available(self) -> list[str]:
        """List available formatter names."""
        return sorted(self._registry.keys())
