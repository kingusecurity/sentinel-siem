"""Timing Middleware for Sentinel SIEM.

Request timing and performance metrics.
"""

from __future__ import annotations

import time
from typing import Callable, Awaitable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response


class TimingMiddleware(BaseHTTPMiddleware):
    """Middleware that adds timing information.

    Measures request processing time and adds headers.

    Example:
        app.add_middleware(TimingMiddleware)
    """

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Process request and measure timing.

        Args:
            request: Incoming request.
            call_next: Next middleware/endpoint handler.

        Returns:
            Response with timing headers.
        """
        start_time = time.perf_counter()

        # Process request
        response = await call_next(request)

        # Calculate duration
        duration_ms = (time.perf_counter() - start_time) * 1000

        # Store timing in request state
        request.state.processing_time_ms = duration_ms

        # Add timing headers
        response.headers["X-Process-Time-Ms"] = f"{duration_ms:.2f}"
        response.headers["X-Request-Start"] = str(start_time)

        return response
