"""Compression Middleware for Sentinel SIEM.

Response compression support.
"""

from __future__ import annotations

import gzip
import io
from typing import Callable, Awaitable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse


class CompressionMiddleware(BaseHTTPMiddleware):
    """Middleware that compresses responses.

    Supports gzip compression based on Accept-Encoding header.

    Example:
        app.add_middleware(CompressionMiddleware)
    """

    def __init__(self, app: Any, minimum_size: int = 500) -> None:
        """Initialize compression middleware.

        Args:
            app: ASGI application.
            minimum_size: Minimum response size for compression.
        """
        super().__init__(app)
        self.minimum_size = minimum_size

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Process request and compress response if applicable.

        Args:
            request: Incoming request.
            call_next: Next middleware/endpoint handler.

        Returns:
            Potentially compressed response.
        """
        # Check if client accepts gzip
        accept_encoding = request.headers.get("accept-encoding", "")
        if "gzip" not in accept_encoding:
            return await call_next(request)

        # Process request
        response = await call_next(request)

        # Check if response should be compressed
        content_type = response.headers.get("content-type", "")
        if not self._should_compress(content_type):
            return response

        # Get response body
        body = b""
        async for chunk in response.body_iterator:
            if isinstance(chunk, str):
                body += chunk.encode("utf-8")
            else:
                body += chunk

        # Check size threshold
        if len(body) < self.minimum_size:
            return Response(
                content=body,
                status_code=response.status_code,
                headers=dict(response.headers),
                media_type=response.media_type,
            )

        # Compress
        compressed = gzip.compress(body)

        # Create new response
        headers = dict(response.headers)
        headers["content-encoding"] = "gzip"
        headers["content-length"] = str(len(compressed))

        return Response(
            content=compressed,
            status_code=response.status_code,
            headers=headers,
            media_type=response.media_type,
        )

    def _should_compress(self, content_type: str) -> bool:
        """Check if content type should be compressed.

        Args:
            content_type: Response content type.

        Returns:
            True if should compress.
        """
        compressible_types = [
            "text/",
            "application/json",
            "application/xml",
            "application/javascript",
        ]
        return any(ct in content_type for ct in compressible_types)
