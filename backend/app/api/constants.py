"""API Constants for Sentinel SIEM.

Defines API-wide constants, headers, and configuration values.
"""

from __future__ import annotations


# API Information
API_TITLE = "Sentinel SIEM"
API_DESCRIPTION = "Enterprise Security Information and Event Management Platform"
API_VERSION = "0.3.0"
API_DOCS_URL = "/docs"
API_REDOC_URL = "/redoc"
API_OPENAPI_URL = "/openapi.json"

# API Path Prefix
API_V1_PREFIX = "/api/v1"
API_V2_PREFIX = "/api/v2"  # Future

# Headers
HEADER_REQUEST_ID = "X-Request-ID"
HEADER_CORRELATION_ID = "X-Correlation-ID"
HEADER_API_VERSION = "X-API-Version"
HEADER_RATE_LIMIT = "X-RateLimit-Limit"
HEADER_RATE_LIMIT_REMAINING = "X-RateLimit-Remaining"
HEADER_RATE_LIMIT_RESET = "X-RateLimit-Reset"

# Pagination Defaults
DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 100
DEFAULT_PAGE = 1

# Cursor Pagination
CURSOR_PAGE_SIZE = 20
MAX_CURSOR_PAGE_SIZE = 100

# Rate Limiting (Future)
DEFAULT_RATE_LIMIT = 100
DEFAULT_RATE_WINDOW = 60  # seconds

# Timeouts
REQUEST_TIMEOUT = 30  # seconds
SHUTDOWN_TIMEOUT = 10  # seconds

# CORS
CORS_ALLOW_ORIGINS = ["*"]
CORS_ALLOW_METHODS = ["*"]
CORS_ALLOW_HEADERS = ["*"]

# Security Headers
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "X-XSS-Protection": "1; mode=block",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}

# Trusted Hosts
TRUSTED_HOSTS = ["*"]  # Configure for production

# Health Check
HEALTH_CHECK_TIMEOUT = 5  # seconds

# Logging
LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
LOG_DATE_FORMAT = "%Y-%m-%dT%H:%M:%S"
