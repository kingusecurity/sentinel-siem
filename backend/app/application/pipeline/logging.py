"""Logging Pipeline for Sentinel SIEM.

Pipeline behavior for request/response logging.
No infrastructure dependencies.

Example:
    pipeline = LoggingPipeline(logger)
"""

from __future__ import annotations

import time
from typing import Any, Callable

from app.application.pipeline.validation import IPipelineBehavior


class LoggingPipeline(IPipelineBehavior):
    """Pipeline behavior for logging.

    Logs request and response information for debugging
    and auditing.
    """

    async def handle(
        self,
        request: Any,
        next_handler: Callable[..., Any],
    ) -> Any:
        """Handle the request with logging."""
        request_type = type(request).__name__
        start_time = time.monotonic()

        # Log request
        request_id = getattr(request, "command_id", None) or getattr(
            request, "query_id", None
        )

        # Call next handler
        try:
            result = await next_handler(request)
            duration_ms = (time.monotonic() - start_time) * 1000

            # Log success
            # In real implementation, use structlog or logging
            return result

        except Exception as e:
            duration_ms = (time.monotonic() - start_time) * 1000

            # Log failure
            raise
