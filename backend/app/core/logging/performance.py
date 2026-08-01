"""Performance logging foundation for Sentinel SIEM.

Provides infrastructure for timing operations, tracking resource
usage, and preparing performance data for future metrics integration.

Design principles:
- Performance logging is opt-in per operation
- Timers are context-manager based for clean syntax
- Performance data is structured and typed
- Extension points for Prometheus, OpenTelemetry, Grafana
- No global mutable state — each timer is independent

Usage:
    from app.core.logging.performance import PerformanceLogger, Timer

    logger = PerformanceLogger(service_name="sentinel-siem")

    # Context manager for timing
    with logger.timer("database_query"):
        await db.execute(query)

    # Decorator for timing
    @logger.timed("api_endpoint")
    async def handler():
        ...

    # Manual timing
    timer = logger.start_timer("slow_operation")
    # ... do work ...
    timer.stop()
"""

from __future__ import annotations

import functools
import logging
import time
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, TypeVar, overload

from app.core.logging.context import get_context
from app.core.logging.exceptions import LoggingError


F = TypeVar("F", bound=Callable[..., Any])


@dataclass
class TimingResult:
    """Result of a timed operation.

    Attributes:
        operation: The operation name.
        duration_ms: Duration in milliseconds.
        duration_s: Duration in seconds.
        start_time: When the timer started.
        end_time: When the timer ended.
        success: Whether the operation completed without error.
        error: Error message if the operation failed.
        metadata: Additional timing metadata.
    """

    operation: str
    duration_ms: float
    duration_s: float
    start_time: str
    end_time: str
    success: bool = True
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for logging."""
        result: dict[str, Any] = {
            "operation": self.operation,
            "duration_ms": round(self.duration_ms, 2),
            "duration_s": round(self.duration_s, 4),
            "start_time": self.start_time,
            "end_time": self.end_time,
            "success": self.success,
        }

        if self.error:
            result["error"] = self.error
        if self.metadata:
            result["metadata"] = self.metadata

        return result


class Timer:
    """Manual timer for performance measurement.

    Use via the PerformanceLogger.start_timer() method.

    Example:
        timer = logger.start_timer("slow_query")
        result = await db.execute(query)
        timer.stop()
    """

    def __init__(
        self,
        operation: str,
        logger: logging.Logger,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Initialize the timer.

        Args:
            operation: The operation being timed.
            logger: The logger to emit timing data to.
            metadata: Additional metadata for the timing record.
        """
        self._operation = operation
        self._logger = logger
        self._metadata = metadata or {}
        self._start_time = time.monotonic()
        self._start_dt = datetime.now(timezone.utc)
        self._stopped = False

    def stop(
        self,
        success: bool = True,
        error: str | None = None,
        **extra_metadata: Any,
    ) -> TimingResult:
        """Stop the timer and emit the timing record.

        Args:
            success: Whether the operation succeeded.
            error: Error message if the operation failed.
            **extra_metadata: Additional metadata to merge.

        Returns:
            The TimingResult with duration information.
        """
        if self._stopped:
            raise LoggingError(
                f"Timer '{self._operation}' already stopped"
            )

        self._stopped = True
        end_time = time.monotonic()
        end_dt = datetime.now(timezone.utc)
        duration_s = end_time - self._start_time
        duration_ms = duration_s * 1000

        # Merge metadata
        metadata = {**self._metadata, **extra_metadata}

        # Add context
        ctx = get_context()
        if ctx.correlation_id:
            metadata["correlation_id"] = ctx.correlation_id
        if ctx.request_id:
            metadata["request_id"] = ctx.request_id
        if ctx.user_id:
            metadata["user_id"] = ctx.user_id

        result = TimingResult(
            operation=self._operation,
            duration_ms=duration_ms,
            duration_s=duration_s,
            start_time=self._start_dt.isoformat(),
            end_time=end_dt.isoformat(),
            success=success,
            error=error,
            metadata=metadata,
        )

        # Log the timing data
        log_data = result.to_dict()
        log_data["service_name"] = self._metadata.get(
            "service_name", "sentinel-siem"
        )

        self._logger.log(
            logging.INFO,
            "performance_timing",
            extra=log_data,
        )

        return result


class PerformanceLogger:
    """Dedicated performance logging.

    Provides methods for timing operations and tracking
    resource usage. Performance data is structured for
    future metrics integration.

    Example:
        logger = PerformanceLogger(service_name="sentinel-siem")

        with logger.timer("database_query") as timer:
            result = await db.execute(query)

        # timer.result contains the TimingResult
    """

    def __init__(self, service_name: str = "sentinel-siem") -> None:
        """Initialize the performance logger.

        Args:
            service_name: The service name for performance records.
        """
        self._service_name = service_name
        self._logger = logging.getLogger("sentinel.performance")
        self._logger.propagate = False

    @contextmanager
    def timer(
        self,
        operation: str,
        **metadata: Any,
    ):
        """Context manager for timing operations.

        Args:
            operation: The operation being timed.
            **metadata: Additional metadata for the timing record.

        Yields:
            A Timer instance that can be used to stop timing
            and access the result.

        Example:
            with logger.timer("db_query") as t:
                result = await db.execute(query)
            print(t.result.duration_ms)
        """
        timer_obj = Timer(
            operation=operation,
            logger=self._logger,
            metadata={**metadata, "service_name": self._service_name},
        )
        error = None
        success = True

        try:
            yield timer_obj
        except Exception as e:
            success = False
            error = str(e)
            raise
        finally:
            timer_obj.stop(success=success, error=error)

    def timed(
        self,
        operation: str,
        **metadata: Any,
    ) -> Callable[[F], F]:
        """Decorator for timing functions.

        Args:
            operation: The operation name.
            **metadata: Additional metadata.

        Returns:
            A decorator that times the wrapped function.

        Example:
            @logger.timed("database_query")
            async def get_users():
                return await db.execute(select(User))
        """

        def decorator(func: F) -> F:
            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                with self.timer(operation, **metadata):
                    return func(*args, **kwargs)

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                with self.timer(operation, **metadata):
                    return await func(*args, **kwargs)

            if functools.iscoroutinefunction(func):
                return async_wrapper  # type: ignore[return-value]
            return wrapper  # type: ignore[return-value]

        return decorator

    def start_timer(
        self,
        operation: str,
        **metadata: Any,
    ) -> Timer:
        """Start a manual timer.

        Use this when context managers aren't suitable
        (e.g., timing across async boundaries).

        Args:
            operation: The operation name.
            **metadata: Additional metadata.

        Returns:
            A Timer instance. Call timer.stop() when done.

        Example:
            timer = logger.start_timer("slow_operation")
            await do_work()
            timer.stop()
        """
        return Timer(
            operation=operation,
            logger=self._logger,
            metadata={**metadata, "service_name": self._service_name},
        )

    def log_metric(
        self,
        name: str,
        value: float,
        unit: str = "count",
        **metadata: Any,
    ) -> None:
        """Log a metric value.

        Useful for tracking counters, gauges, and other
        numerical metrics in the log stream.

        Args:
            name: The metric name.
            value: The metric value.
            unit: The metric unit (count, bytes, ms, etc.).
            **metadata: Additional metadata.
        """
        ctx = get_context()

        log_data: dict[str, Any] = {
            "metric_name": name,
            "metric_value": value,
            "metric_unit": unit,
            "service_name": self._service_name,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        if ctx.correlation_id:
            log_data["correlation_id"] = ctx.correlation_id
        if metadata:
            log_data["metric_metadata"] = metadata

        self._logger.log(
            logging.INFO,
            "performance_metric",
            extra=log_data,
        )

    def log_memory_usage(
        self,
        operation: str = "",
        **metadata: Any,
    ) -> None:
        """Log current memory usage.

        Uses resource module to track process memory.

        Args:
            operation: The operation context.
            **metadata: Additional metadata.
        """
        try:
            import resource
            usage = resource.getrusage(resource.RUSAGE_SELF)
            # maxrss is in KB on Linux, bytes on macOS
            mem_mb = usage.ru_maxrss / 1024  # Convert to MB

            self.log_metric(
                name="memory.maxrss",
                value=mem_mb,
                unit="MB",
                operation=operation,
                **metadata,
            )
        except ImportError:
            # resource module not available on Windows
            pass


# ── Extension Points ──────────────────────────────────────

class PrometheusExporter:
    """EXTENSION POINT — Prometheus metrics export.

    Not implemented. When integrating:
    1. Install prometheus-client
    2. Create Counter, Histogram, Gauge metrics
    3. Expose /metrics endpoint
    4. Map performance_logger metrics to Prometheus metrics
    """

    pass


class OpenTelemetryExporter:
    """EXTENSION POINT — OpenTelemetry metrics export.

    Not implemented. When integrating:
    1. Install opentelemetry-sdk
    2. Create Meter and instruments
    3. Map performance_logger metrics to OTel metrics
    """

    pass


class GrafanaExporter:
    """EXTENSION POINT — Grafana/Loki metrics export.

    Not implemented. When integrating:
    1. Use Loki log aggregation
    2. Map performance logs to Grafana dashboards
    3. Create alerting rules for performance thresholds
    """

    pass
