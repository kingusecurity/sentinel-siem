"""API Middleware for Sentinel SIEM.

Request/response processing middleware components.
"""

from app.api.middleware.request_id import RequestIDMiddleware
from app.api.middleware.correlation import CorrelationMiddleware
from app.api.middleware.logging import LoggingMiddleware
from app.api.middleware.timing import TimingMiddleware
from app.api.middleware.compression import CompressionMiddleware
from app.api.middleware.security_headers import SecurityHeadersMiddleware
from app.api.middleware.trusted_hosts import TrustedHostMiddleware
from app.api.middleware.exception_handler import ExceptionHandlerMiddleware

__all__ = [
    "RequestIDMiddleware",
    "CorrelationMiddleware",
    "LoggingMiddleware",
    "TimingMiddleware",
    "CompressionMiddleware",
    "SecurityHeadersMiddleware",
    "TrustedHostMiddleware",
    "ExceptionHandlerMiddleware",
]
