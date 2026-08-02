"""Security Headers Middleware for Sentinel SIEM.

Adds security headers to responses.
"""

from __future__ import annotations

from typing import Callable, Awaitable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from app.api.constants import SECURITY_HEADERS


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Middleware that adds security headers.

    Adds common security headers to all responses.

    Example:
        app.add_middleware(SecurityHeadersMiddleware)
    """

    def __init__(
        self,
        app: Any,
        headers: dict[str, str] | None = None,
    ) -> None:
        """Initialize security headers middleware.

        Args:
            app: ASGI application.
            headers: Custom headers to add.
        """
        super().__init__(app)
        self.headers = headers or SECURITY_HEADERS

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Process request and add security headers.

        Args:
            request: Incoming request.
            call_next: Next middleware/endpoint handler.

        Returns:
            Response with security headers.
        """
        # Process request
        response = await call_next(request)

        # Add security headers
        for header, value in self.headers.items():
            response.headers[header] = value

        return response
