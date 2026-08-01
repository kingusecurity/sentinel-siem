"""Log handlers for Sentinel SIEM.

Provides handler implementations for different output destinations:
- ConsoleHandler: stderr/stdout with color support
- FileHandler: Simple file output
- RotatingFileHandler: Size-based log rotation
- JSONLineHandler: One JSON object per line
- HandlerFactory: Creates handlers from configuration

Design principles:
- Handlers wrap stdlib logging handlers for compatibility
- Handlers are configured via the factory, not instantiated directly
- Handlers support structured logging output
- Extension points for future: syslog, cloud, SIEM export, OTel

Usage:
    from app.core.logging.handlers import HandlerFactory

    factory = HandlerFactory()
    handler = factory.create("console")
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import sys
from pathlib import Path
from typing import Any

from app.core.logging.constants import (
    DEFAULT_BACKUP_COUNT,
    DEFAULT_LOG_DIR,
    DEFAULT_LOG_ENCODING,
    DEFAULT_LOG_FILE,
    DEFAULT_MAX_BYTES,
)
from app.core.logging.exceptions import HandlerError
from app.core.logging.formatters import (
    BaseFormatter,
    CompactFormatter,
    DevelopmentFormatter,
    ProductionFormatter,
)


class BaseHandler(logging.Handler):
    """Base class for Sentinel SIEM handlers.

    Provides common functionality and error handling for all
    custom handlers.
    """

    def __init__(
        self,
        formatter: BaseFormatter | None = None,
        level: int | str = logging.NOTSET,
    ) -> None:
        """Initialize the handler.

        Args:
            formatter: The formatter to use. Uses default if None.
            level: Minimum log level for this handler.
        """
        super().__init__(level=level)
        if formatter is not None:
            self.setFormatter(formatter)

    def emit(self, record: logging.LogRecord) -> None:
        """Emit a log record.

        Subclasses must implement this method.

        Args:
            record: The log record to emit.
        """
        raise NotImplementedError

    def emit_with_fallback(self, record: logging.LogRecord) -> None:
        """Emit a record with error fallback.

        If the handler fails to emit, it attempts to write
        a fallback message to stderr.

        Args:
            record: The log record to emit.
        """
        try:
            self.emit(record)
        except Exception:
            # Handler errors should never crash the application
            try:
                msg = f"Handler {self.__class__.__name__} failed: {record.getMessage()}\n"
                sys.stderr.write(msg)
                sys.stderr.flush()
            except Exception:
                pass


class ConsoleHandler(BaseHandler):
    """Handler for console (stderr/stdout) output.

    Supports colorized output for terminal environments.
    """

    def __init__(
        self,
        stream: Any = None,
        formatter: BaseFormatter | None = None,
        level: int | str = logging.NOTSET,
    ) -> None:
        """Initialize the console handler.

        Args:
            stream: Output stream (defaults to stderr).
            formatter: The formatter to use.
            level: Minimum log level.
        """
        super().__init__(formatter=formatter, level=level)
        self._stream = stream or sys.stderr
        self._handler = logging.StreamHandler(self._stream)
        if formatter is not None:
            self._handler.setFormatter(formatter)

    def emit(self, record: logging.LogRecord) -> None:
        """Emit a record to the console stream."""
        self._handler.emit(record)

    def flush(self) -> None:
        """Flush the output stream."""
        self._handler.flush()


class FileHandler(BaseHandler):
    """Handler for simple file output.

    Writes log records to a file. Does not rotate — use
    RotatingFileHandler for production file logging.
    """

    def __init__(
        self,
        filename: str | Path,
        formatter: BaseFormatter | None = None,
        level: int | str = logging.NOTSET,
        encoding: str = DEFAULT_LOG_ENCODING,
        mode: str = "a",
    ) -> None:
        """Initialize the file handler.

        Args:
            filename: Path to the log file.
            formatter: The formatter to use.
            level: Minimum log level.
            encoding: File encoding.
            mode: File open mode (default: append).
        """
        super().__init__(formatter=formatter, level=level)
        self._filename = str(filename)
        self._handler = logging.FileHandler(
            self._filename,
            mode=mode,
            encoding=encoding,
        )
        if formatter is not None:
            self._handler.setFormatter(formatter)

    def emit(self, record: logging.LogRecord) -> None:
        """Emit a record to the log file."""
        self._handler.emit(record)

    def flush(self) -> None:
        """Flush the file buffer."""
        self._handler.flush()

    def close(self) -> None:
        """Close the file handler."""
        self._handler.close()
        super().close()


class RotatingFileHandler(BaseHandler):
    """Handler for size-based log rotation.

    Automatically rotates log files when they reach a maximum size.
    Keeps a configurable number of backup files.

    Example:
        handler = RotatingFileHandler(
            filename="logs/sentinel.log",
            max_bytes=50 * 1024 * 1024,  # 50 MB
            backup_count=10,
        )
    """

    def __init__(
        self,
        filename: str | Path,
        max_bytes: int = DEFAULT_MAX_BYTES,
        backup_count: int = DEFAULT_BACKUP_COUNT,
        formatter: BaseFormatter | None = None,
        level: int | str = logging.NOTSET,
        encoding: str = DEFAULT_LOG_ENCODING,
    ) -> None:
        """Initialize the rotating file handler.

        Args:
            filename: Path to the log file.
            max_bytes: Maximum file size before rotation.
            backup_count: Number of backup files to keep.
            formatter: The formatter to use.
            level: Minimum log level.
            encoding: File encoding.
        """
        super().__init__(formatter=formatter, level=level)

        # Ensure log directory exists
        log_path = Path(filename)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        self._filename = str(filename)
        self._handler = logging.handlers.RotatingFileHandler(
            self._filename,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding=encoding,
        )
        if formatter is not None:
            self._handler.setFormatter(formatter)

    def emit(self, record: logging.LogRecord) -> None:
        """Emit a record to the rotating log file."""
        self._handler.emit(record)

    def flush(self) -> None:
        """Flush the file buffer."""
        self._handler.flush()

    def close(self) -> None:
        """Close the file handler."""
        self._handler.close()
        super().close()

    @property
    def should_rollover(self) -> bool:
        """Check if a rollover should occur."""
        return self._handler.shouldRollover(
            logging.LogRecord(
                name="", level=0, pathname="", lineno=0,
                msg="", args=(), exc_info=None,
            )
        )


class TimedRotatingFileHandler(BaseHandler):
    """Handler for time-based log rotation.

    Rotates log files on a time interval (daily, hourly, etc.).
    """

    def __init__(
        self,
        filename: str | Path,
        when: str = "midnight",
        interval: int = 1,
        backup_count: int = DEFAULT_BACKUP_COUNT,
        formatter: BaseFormatter | None = None,
        level: int | str = logging.NOTSET,
        encoding: str = DEFAULT_LOG_ENCODING,
    ) -> None:
        """Initialize the timed rotating file handler.

        Args:
            filename: Path to the log file.
            when: Rotation interval type (midnight, h, d, etc.).
            interval: Multiplier for the rotation interval.
            backup_count: Number of backup files to keep.
            formatter: The formatter to use.
            level: Minimum log level.
            encoding: File encoding.
        """
        super().__init__(formatter=formatter, level=level)

        log_path = Path(filename)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        self._filename = str(filename)
        self._handler = logging.handlers.TimedRotatingFileHandler(
            self._filename,
            when=when,
            interval=interval,
            backupCount=backup_count,
            encoding=encoding,
        )
        if formatter is not None:
            self._handler.setFormatter(formatter)

    def emit(self, record: logging.LogRecord) -> None:
        """Emit a record to the timed rotating log file."""
        self._handler.emit(record)

    def flush(self) -> None:
        """Flush the file buffer."""
        self._handler.flush()

    def close(self) -> None:
        """Close the file handler."""
        self._handler.close()
        super().close()


class JSONLineHandler(BaseHandler):
    """Handler for JSON Lines (NDJSON) output.

    Each log record is written as a single JSON object on its own
    line. Ideal for log aggregation pipelines.

    Note: This handler works with structlog's JSONRenderer.
    The formatter should handle JSON serialization.
    """

    def __init__(
        self,
        filename: str | Path,
        formatter: BaseFormatter | None = None,
        level: int | str = logging.NOTSET,
        encoding: str = DEFAULT_LOG_ENCODING,
    ) -> None:
        """Initialize the JSON line handler.

        Args:
            filename: Path to the log file.
            formatter: The formatter (should produce JSON).
            level: Minimum log level.
            encoding: File encoding.
        """
        super().__init__(formatter=formatter, level=level)

        log_path = Path(filename)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        self._filename = str(filename)
        self._handler = logging.FileHandler(
            self._filename,
            mode="a",
            encoding=encoding,
        )
        if formatter is not None:
            self._handler.setFormatter(formatter)

    def emit(self, record: logging.LogRecord) -> None:
        """Emit a JSON-formatted record."""
        self._handler.emit(record)

    def flush(self) -> None:
        """Flush the file buffer."""
        self._handler.flush()

    def close(self) -> None:
        """Close the file handler."""
        self._handler.close()
        super().close()


# ── Handler Factory ───────────────────────────────────────

class HandlerFactory:
    """Factory for creating log handlers.

    Supports registration of custom handlers and provides
    a clean API for creating handlers from configuration.

    Example:
        factory = HandlerFactory()
        handler = factory.create("console")

        # Register a custom handler
        factory.register("syslog", MySyslogHandler)
    """

    _registry: dict[str, type[BaseHandler]] = {
        "console": ConsoleHandler,
        "file": FileHandler,
        "rotating_file": RotatingFileHandler,
        "timed_rotating_file": TimedRotatingFileHandler,
        "json_line": JSONLineHandler,
    }

    def create(
        self,
        handler_name: str = "console",
        **kwargs: Any,
    ) -> BaseHandler:
        """Create a handler by name.

        Args:
            handler_name: The handler name.
            **kwargs: Additional keyword arguments for the handler.

        Returns:
            A BaseHandler instance.

        Raises:
            HandlerError: If the handler name is not registered.
        """
        handler_cls = self._registry.get(handler_name)
        if handler_cls is None:
            available = ", ".join(sorted(self._registry.keys()))
            raise HandlerError(
                f"Unknown handler '{handler_name}'. "
                f"Available: {available}"
            )
        try:
            return handler_cls(**kwargs)
        except Exception as e:
            raise HandlerError(
                f"Failed to create handler '{handler_name}': {e}",
                handler_name=handler_name,
            ) from e

    def register(
        self,
        name: str,
        handler_cls: type[BaseHandler],
    ) -> None:
        """Register a custom handler.

        Args:
            name: The name to register the handler under.
            handler_cls: The handler class.

        Raises:
            TypeError: If handler_cls is not a BaseHandler subclass.
        """
        if not (
            isinstance(handler_cls, type)
            and issubclass(handler_cls, BaseHandler)
        ):
            raise TypeError(
                f"handler_cls must be a BaseHandler subclass, "
                f"got {handler_cls}"
            )
        self._registry[name] = handler_cls

    @property
    def available(self) -> list[str]:
        """List available handler names."""
        return sorted(self._registry.keys())


# ── Future Extension Points ───────────────────────────────

class SyslogHandler(BaseHandler):
    """EXTENSION POINT — Syslog handler.

    Not implemented. When integrating:
    1. Use logging.handlers.SysLogHandler
    2. Configure syslog address and facility
    3. Map log levels to syslog priorities
    """

    def emit(self, record: logging.LogRecord) -> None:
        raise NotImplementedError("Syslog handler not yet implemented")


class CloudLoggingHandler(BaseHandler):
    """EXTENSION POINT — Cloud logging handler.

    Not implemented. When integrating:
    - Google Cloud: google-cloud-logging
    - AWS CloudWatch: watchtower
    - Azure: azure-monitor-opentelemetry
    """

    def emit(self, record: logging.LogRecord) -> None:
        raise NotImplementedError("Cloud logging handler not yet implemented")


class SIEMExportHandler(BaseHandler):
    """EXTENSION POINT — SIEM export handler.

    Not implemented. When integrating:
    - CEF format for ArcSight, QRadar
    - LEEF for IBM QRadar
    - Custom JSON for Sentinel
    """

    def emit(self, record: logging.LogRecord) -> None:
        raise NotImplementedError("SIEM export handler not yet implemented")


class OpenTelemetryHandler(BaseHandler):
    """EXTENSION POINT — OpenTelemetry log handler.

    Not implemented. When integrating:
    1. Install opentelemetry-sdk
    2. Use opentelemetry.sdk._logs.LogEmitter
    3. Map log records to OTel log records
    """

    def emit(self, record: logging.LogRecord) -> None:
        raise NotImplementedError("OpenTelemetry handler not yet implemented")
