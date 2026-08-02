"""Correlation Middleware for Sentinel SIEM.

Adds correlation ID for distributed tracing.
"""

from __future__ import annotations

import uuid
from typing import Callable, Awaitable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from app.api.constants import HEADER_CORRELATION_ID


class CorrelationMiddleware(BaseHTTPMiddleware):
    """Middleware that adds correlation ID.

    Enables distributed tracing across services.
    If the client provides a correlation ID, it is used; otherwise, one is generated.

    Example:
        app.add_middleware(CorrelationMiddleware)
    """

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Process request and add correlation ID.

        Args:
            request: Incoming request.
            call_next: Next middleware/endpoint handler.

        Returns:
            Response with correlation ID header.
        """
        # Get or generate correlation ID
        correlation_id = request.headers.get(HEADER_CORRELATION_ID)
        if not correlation_id:
            correlation_id = str(uuid.uuid4())

        # Store in request state
        request.state.correlation_id = correlation_id

        # Process request
        response = await call_next(request)

        # Add correlation ID to response headers
        response.headers[HEADER_CORRELATION_ID] = correlation_id

        return response
