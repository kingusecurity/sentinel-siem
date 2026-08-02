"""Trusted Hosts Middleware for Sentinel SIEM.

Host validation middleware.
"""

from __future__ import annotations

import re
from typing import Callable, Awaitable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from app.api.constants import TRUSTED_HOSTS


class TrustedHostMiddleware(BaseHTTPMiddleware):
    """Middleware that validates request hosts.

    Validates that requests come from trusted hosts.

    Example:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=["api.example.com"])
    """

    def __init__(
        self,
        app: Any,
        allowed_hosts: list[str] | None = None,
    ) -> None:
        """Initialize trusted hosts middleware.

        Args:
            app: ASGI application.
            allowed_hosts: List of allowed hosts. Use ["*"] to allow all.
        """
        super().__init__(app)
        self.allowed_hosts = allowed_hosts or TRUSTED_HOSTS
        self.allow_all = "*" in self.allowed_hosts

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Process request and validate host.

        Args:
            request: Incoming request.
            call_next: Next middleware/endpoint handler.

        Returns:
            Response.

        Raises:
            HTTPException: If host is not trusted.
        """
        if self.allow_all:
            return await call_next(request)

        host = request.headers.get("host", "")
        if not self._is_trusted_host(host):
            from starlette.exceptions import HTTPException
            raise HTTPException(status_code=400, detail="Invalid host header")

        return await call_next(request)

    def _is_trusted_host(self, host: str) -> bool:
        """Check if host is trusted.

        Args:
            host: Request host.

        Returns:
            True if host is trusted.
        """
        # Remove port if present
        if ":" in host:
            host = host.rsplit(":", 1)[0]

        for pattern in self.allowed_hosts:
            if self._match_host(pattern, host):
                return True
        return False

    def _match_host(self, pattern: str, host: str) -> bool:
        """Match host against pattern.

        Args:
            pattern: Host pattern (supports wildcards).
            host: Request host.

        Returns:
            True if matches.
        """
        # Convert wildcard pattern to regex
        regex_pattern = pattern.replace("*", ".*")
        return bool(re.match(f"^{regex_pattern}$", host))
