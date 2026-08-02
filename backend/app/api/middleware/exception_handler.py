"""Exception Handler Middleware for Sentinel SIEM.

Global exception handling middleware.
"""

from __future__ import annotations

import logging
import traceback
from typing import Callable, Awaitable
from datetime import datetime, timezone

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response, ORJSONResponse

from app.api.constants import API_VERSION

logger = logging.getLogger(__name__)


class ExceptionHandlerMiddleware(BaseHTTPMiddleware):
    """Middleware that handles exceptions globally.

    Catches unhandled exceptions and returns RFC 7807 Problem Details responses.

    Example:
        app.add_middleware(ExceptionHandlerMiddleware)
    """

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Process request and handle exceptions.

        Args:
            request: Incoming request.
            call_next: Next middleware/endpoint handler.

        Returns:
            Response or error response.
        """
        try:
            return await call_next(request)
        except Exception as exc:
            return self._handle_exception(request, exc)

    def _handle_exception(
        self,
        request: Request,
        exc: Exception,
    ) -> ORJSONResponse:
        """Handle exception and create error response.

        Args:
            request: Incoming request.
            exc: Exception that occurred.

        Returns:
            RFC 7807 Problem Details response.
        """
        # Log the exception
        logger.error(
            f"Unhandled exception: {exc}",
            exc_info=True,
            extra={
                "path": request.url.path,
                "method": request.method,
            },
        )

        # Get request details
        request_id = getattr(request.state, "request_id", None)
        correlation_id = getattr(request.state, "correlation_id", None)

        # Build problem details
        problem = {
            "type": "https://api.sentinel-siem.com/errors/internal",
            "title": "Internal Server Error",
            "status": 500,
            "detail": "An unexpected error occurred",
            "instance": str(request.url),
            "meta": {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "version": API_VERSION,
                "request_id": request_id,
                "correlation_id": correlation_id,
            },
        }

        # Add debug info in development
        import os
        if os.getenv("ENVIRONMENT") == "development":
            problem["extensions"] = {
                "error": str(exc),
                "type": type(exc).__name__,
                "traceback": traceback.format_exc(),
            }

        return ORJSONResponse(
            status_code=500,
            content=problem,
        )
