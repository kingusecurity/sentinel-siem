"""Logging Middleware for Sentinel SIEM.

Request/response logging.
"""

from __future__ import annotations

import time
import logging
from typing import Callable, Awaitable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

logger = logging.getLogger("sentinel.api.access")


class LoggingMiddleware(BaseHTTPMiddleware):
    """Middleware that logs requests and responses.

    Logs request method, path, status code, and duration.

    Example:
        app.add_middleware(LoggingMiddleware)
    """

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Process request and log details.

        Args:
            request: Incoming request.
            call_next: Next middleware/endpoint handler.

        Returns:
            Response.
        """
        start_time = time.time()

        # Get request details
        method = request.method
        path = request.url.path
        query_params = str(request.query_params) if request.query_params else ""
        client_ip = request.client.host if request.client else "unknown"

        # Get request ID if available
        request_id = getattr(request.state, "request_id", None)
        correlation_id = getattr(request.state, "correlation_id", None)

        # Log request
        logger.info(
            f"Request: {method} {path}",
            extra={
                "method": method,
                "path": path,
                "query_params": query_params,
                "client_ip": client_ip,
                "request_id": request_id,
                "correlation_id": correlation_id,
            },
        )

        # Process request
        response = await call_next(request)

        # Calculate duration
        duration_ms = (time.time() - start_time) * 1000

        # Log response
        logger.info(
            f"Response: {method} {path} {response.status_code} ({duration_ms:.2f}ms)",
            extra={
                "method": method,
                "path": path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
                "request_id": request_id,
                "correlation_id": correlation_id,
            },
        )

        return response
