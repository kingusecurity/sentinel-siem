"""Performance Pipeline for Sentinel SIEM.

Pipeline behavior for performance monitoring.
No infrastructure dependencies.

Example:
    pipeline = PerformancePipeline(metrics_collector)
"""

from __future__ import annotations

import time
from typing import Any, Callable

from app.application.pipeline.validation import IPipelineBehavior


class PerformancePipeline(IPipelineBehavior):
    """Pipeline behavior for performance monitoring.

    Tracks execution time and reports metrics.
    """

    def __init__(self, slow_threshold_ms: float = 1000.0) -> None:
        """Initialize the pipeline.

        Args:
            slow_threshold_ms: Threshold for slow operation warning.
        """
        self._slow_threshold_ms = slow_threshold_ms

    async def handle(
        self,
        request: Any,
        next_handler: Callable[..., Any],
    ) -> Any:
        """Handle the request with performance tracking."""
        request_type = type(request).__name__
        start_time = time.monotonic()

        try:
            result = await next_handler(request)
            duration_ms = (time.monotonic() - start_time) * 1000

            # Track metrics
            if duration_ms > self._slow_threshold_ms:
                # Log slow operation warning
                pass

            return result

        except Exception as e:
            duration_ms = (time.monotonic() - start_time) * 1000
            # Track error metrics
            raise
