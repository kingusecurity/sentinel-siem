"""Request ID Middleware for Sentinel SIEM.

Adds unique request ID to each request.
"""

from __future__ import annotations

import uuid
from typing import Callable, Awaitable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from app.api.constants import HEADER_REQUEST_ID


class RequestIDMiddleware(BaseHTTPMiddleware):
    """Middleware that adds unique request ID.

    Ensures every request has a unique identifier for tracking.
    If the client provides a request ID, it is used; otherwise, one is generated.

    Example:
        app.add_middleware(RequestIDMiddleware)
    """

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Process request and add request ID.

        Args:
            request: Incoming request.
            call_next: Next middleware/endpoint handler.

        Returns:
            Response with request ID header.
        """
        # Get or generate request ID
        request_id = request.headers.get(HEADER_REQUEST_ID)
        if not request_id:
            request_id = str(uuid.uuid4())

        # Store in request state
        request.state.request_id = request_id

        # Process request
        response = await call_next(request)

        # Add request ID to response headers
        response.headers[HEADER_REQUEST_ID] = request_id

        return response
