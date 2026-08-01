"""FastAPI logging middleware for Sentinel SIEM.

Provides middleware classes for automatic request/response logging,
timing, correlation ID injection, and error logging.

This module is a DESIGN ONLY — no FastAPI routes or endpoints
are implemented. The middleware is designed for future integration.

Design principles:
- Middleware is ASGI-native (not WSGI)
- Correlation IDs are injected into every request
- Request/response timing is automatic
- Errors are logged with full context
- Middleware is composable and order-independent
- No business logic — only logging concerns

Usage (future):
    from fastapi import FastAPI
    from app.core.logging.middleware import (
        RequestLoggingMiddleware,
        TimingMiddleware,
        CorrelationIdMiddleware,
    )

    app = FastAPI()
    app.add_middleware(CorrelationIdMiddleware)
    app.add_middleware(TimingMiddleware)
    app.add_middleware(RequestLoggingMiddleware)
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from typing import Any

from app.core.logging.context import bind_context, new_request_context
from app.core.logging.factory import get_logger


class CorrelationIdMiddleware:
    """Middleware that injects correlation IDs into every request.

    Generates a unique correlation ID for each request and
    adds it to the response headers. The correlation ID is
    also bound to the logging context.

    ASGI middleware signature:
        async def __call__(self, scope, receive, send):
            ...
    """

    def __init__(
        self,
        app: Any,
        header_name: str = "X-Correlation-ID",
        request_id_header: str = "X-Request-ID",
    ) -> None:
        """Initialize the middleware.

        Args:
            app: The ASGI application.
            header_name: Header name for the correlation ID.
            request_id_header: Header name for the request ID.
        """
        self.app = app
        self.header_name = header_name
        self.request_id_header = request_id_header

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Callable[..., Any],
    ) -> None:
        """Process the ASGI request."""
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        # Extract or generate correlation ID
        headers = dict(scope.get("headers", []))
        correlation_id = headers.get(
            self.header_name.lower().encode(),
            uuid.uuid4().hex,
        ).decode() if isinstance(
            headers.get(self.header_name.lower().encode(), b""),
            bytes,
        ) else uuid.uuid4().hex

        request_id = headers.get(
            self.request_id_header.lower().encode(),
            uuid.uuid4().hex,
        ).decode() if isinstance(
            headers.get(self.request_id_header.lower().encode(), b""),
            bytes,
        ) else uuid.uuid4().hex

        # Bind to logging context
        new_request_context(
            correlation_id=correlation_id,
            request_id=request_id,
        )

        # Add correlation ID to response headers
        async def send_wrapper(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                response_headers = list(message.get("headers", []))
                response_headers.append(
                    (self.header_name.lower().encode(), correlation_id.encode())
                )
                response_headers.append(
                    (self.request_id_header.lower().encode(), request_id.encode())
                )
                message["headers"] = response_headers
            await send(message)

        await self.app(scope, receive, send_wrapper)


class TimingMiddleware:
    """Middleware that logs request timing.

    Measures the time taken to process each request and
    logs it as a performance event.

    ASGI middleware signature:
        async def __call__(self, scope, receive, send):
            ...
    """

    def __init__(self, app: Any) -> None:
        """Initialize the middleware.

        Args:
            app: The ASGI application.
        """
        self.app = app
        self._logger = get_logger("sentinel.middleware.timing")

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Callable[..., Any],
    ) -> None:
        """Process the ASGI request."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        start_time = time.monotonic()
        status_code = 200

        async def send_wrapper(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message.get("status", 200)
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            duration_ms = (time.monotonic() - start_time) * 1000

            self._logger.info(
                "request_timing",
                method=scope.get("method", "UNKNOWN"),
                path=scope.get("path", "/"),
                status_code=status_code,
                duration_ms=round(duration_ms, 2),
            )


class RequestLoggingMiddleware:
    """Middleware that logs all incoming requests.

    Logs request details (method, path, query params, client IP)
    and response details (status code, timing).

    ASGI middleware signature:
        async def __call__(self, scope, receive, send):
            ...
    """

    def __init__(
        self,
        app: Any,
        log_request_body: bool = False,
        log_response_body: bool = False,
    ) -> None:
        """Initialize the middleware.

        Args:
            app: The ASGI application.
            log_request_body: Whether to log request bodies.
            log_response_body: Whether to log response bodies.
        """
        self.app = app
        self.log_request_body = log_request_body
        self.log_response_body = log_response_body
        self._logger = get_logger("sentinel.middleware.request")

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Callable[..., Any],
    ) -> None:
        """Process the ASGI request."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # Extract request info
        method = scope.get("method", "UNKNOWN")
        path = scope.get("path", "/")
        query_string = scope.get("query_string", b"").decode()
        client = scope.get("client")
        client_ip = client[0] if client else "unknown"

        # Log request
        self._logger.info(
            "request_started",
            method=method,
            path=path,
            query_string=query_string,
            client_ip=client_ip,
        )

        start_time = time.monotonic()
        status_code = 200

        async def send_wrapper(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message.get("status", 200)
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception as e:
            # Log the error
            self._logger.error(
                "request_error",
                method=method,
                path=path,
                error=str(e),
                error_type=type(e).__name__,
            )
            raise
        finally:
            duration_ms = (time.monotonic() - start_time) * 1000

            # Log response
            log_method = (
                self._logger.warning
                if status_code >= 400
                else self._logger.info
            )
            log_method(
                "request_completed",
                method=method,
                path=path,
                status_code=status_code,
                duration_ms=round(duration_ms, 2),
            )


class ErrorLoggingMiddleware:
    """Middleware that catches and logs unhandled exceptions.

    Ensures all exceptions are logged with full context
    before being re-raised.

    ASGI middleware signature:
        async def __call__(self, scope, receive, send):
            ...
    """

    def __init__(self, app: Any) -> None:
        """Initialize the middleware.

        Args:
            app: The ASGI application.
        """
        self.app = app
        self._logger = get_logger("sentinel.middleware.error")

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Callable[..., Any],
    ) -> None:
        """Process the ASGI request."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        try:
            await self.app(scope, receive, send)
        except Exception as e:
            self._logger.exception(
                "unhandled_exception",
                path=scope.get("path", "/"),
                method=scope.get("method", "UNKNOWN"),
                error=str(e),
                error_type=type(e).__name__,
            )
            raise
