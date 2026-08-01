"""Logging constants for Sentinel SIEM.

Defines custom log levels, redaction patterns, context keys,
and default values for the logging infrastructure.

These constants are NOT configurable — they represent hard limits
and protocol definitions for the logging system.
"""

from __future__ import annotations

import re
from typing import Final

# ── Custom Log Levels ──────────────────────────────────────

# Standard Python log levels (for reference)
# DEBUG    = 10
# INFO     = 20
# WARNING  = 30
# ERROR    = 40
# CRITICAL = 50

# Custom levels — use gaps between standard levels
# to allow future insertion without renumbering.

AUDIT: Final[int] = 25
"""Audit log level — between INFO and WARNING.

Used for compliance-relevant events: logins, permission changes,
data access, configuration changes. Always emitted regardless
of log level filtering (configurable).
"""

SECURITY: Final[int] = 35
"""Security log level — between WARNING and ERROR.

Used for security-relevant events: auth failures, suspicious
activity, rate limiting, token validation failures. Always
emitted regardless of log level filtering (configurable).
"""

# Level name registry for structlog / stdlib integration
CUSTOM_LEVEL_NAMES: Final[dict[str, int]] = {
    "AUDIT": AUDIT,
    "SECURITY": SECURITY,
}

# Levels that should ALWAYS be emitted (never filtered out)
ALWAYS_EMIT_LEVELS: Final[frozenset[int]] = frozenset({AUDIT, SECURITY})

# ── Log Format Constants ──────────────────────────────────

VALID_LOG_FORMATS: Final[frozenset[str]] = frozenset({
    "json",
    "console",
    "compact",
})

DEFAULT_LOG_FORMAT: Final[str] = "json"
DEFAULT_LOG_LEVEL: Final[str] = "INFO"

# ── Context Keys ──────────────────────────────────────────

class ContextKey:
    """Canonical context keys for structlog contextvars.

    These keys are used consistently across all logging infrastructure
    to ensure uniform structured log output.
    """

    CORRELATION_ID: Final[str] = "correlation_id"
    REQUEST_ID: Final[str] = "request_id"
    SESSION_ID: Final[str] = "session_id"
    TRACE_ID: Final[str] = "trace_id"
    SPAN_ID: Final[str] = "span_id"

    # Service identity
    ENVIRONMENT: Final[str] = "environment"
    SERVICE_NAME: Final[str] = "service_name"
    SERVICE_VERSION: Final[str] = "service_version"
    BUILD_ID: Final[str] = "build_id"

    # Actor identity
    USER_ID: Final[str] = "user_id"
    USER_EMAIL: Final[str] = "user_email"
    TENANT_ID: Final[str] = "tenant_id"
    SESSION_TOKEN: Final[str] = "session_token"

    # Domain context
    ASSESSMENT_ID: Final[str] = "assessment_id"
    SCANNER_ID: Final[str] = "scanner_id"
    PLUGIN_ID: Final[str] = "plugin_id"
    ALERT_ID: Final[str] = "alert_id"

    # Performance
    DURATION_MS: Final[str] = "duration_ms"
    OPERATION: Final[str] = "operation"

    # Audit
    AUDIT_ACTION: Final[str] = "audit_action"
    AUDIT_RESOURCE: Final[str] = "audit_resource"
    AUDIT_OUTCOME: Final[str] = "audit_outcome"

    # Security
    SECURITY_EVENT: Final[str] = "security_event"
    SECURITY_SEVERITY: Final[str] = "security_severity"
    SECURITY_SOURCE_IP: Final[str] = "security_source_ip"


# ── Redaction Constants ───────────────────────────────────

REDACTED_PLACEHOLDER: Final[str] = "[REDACTED]"

# Compiled regex patterns for sensitive data detection
# Each pattern captures the sensitive portion to be replaced.

PASSWORD_PATTERNS: Final[list[re.Pattern[str]]] = [
    re.compile(r'(?i)(password|passwd|pwd)\s*[=:]\s*\S+'),
    re.compile(r'(?i)(password|passwd|pwd)\s*["\']?\s*:\s*["\']([^"\']+)'),
]

JWT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
)

API_KEY_PATTERNS: Final[list[re.Pattern[str]]] = [
    re.compile(r'(?i)(api[_-]?key|apikey)\s*[=:]\s*\S+'),
    re.compile(r'(?i)(api[_-]?key|apikey)\s*["\']?\s*:\s*["\']([^"\']+)'),
    # Common API key prefixes
    re.compile(r'sk-[A-Za-z0-9]{20,}'),
    re.compile(r'pk_[A-Za-z0-9]{20,}'),
    re.compile(r'ghp_[A-Za-z0-9]{20,}'),
    re.compile(r'glpat-[A-Za-z0-9_-]{20,}'),
]

SECRET_PATTERNS: Final[list[re.Pattern[str]]] = [
    re.compile(r'(?i)(secret|secret_key|SECRET_KEY)\s*[=:]\s*\S+'),
    re.compile(r'(?i)(secret|secret_key|SECRET_KEY)\s*["\']?\s*:\s*["\']([^"\']+)'),
]

TOKEN_PATTERNS: Final[list[re.Pattern[str]]] = [
    re.compile(r'(?i)(access_token|refresh_token|bearer)\s*[=:]\s*\S+'),
    re.compile(r'(?i)(access_token|refresh_token|bearer)\s*["\']?\s*:\s*["\']([^"\']+)'),
    re.compile(r'(?i)bearer\s+[A-Za-z0-9._-]{20,}'),
]

CREDIT_CARD_PATTERN: Final[re.Pattern[str]] = re.compile(
    r'\b(?:\d[ -]*?){13,16}\b'
)

EMAIL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
)

IP_ADDRESS_PATTERN: Final[re.Pattern[str]] = re.compile(
    r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
)

# ── Handler Defaults ──────────────────────────────────────

DEFAULT_LOG_DIR: Final[str] = "logs"
DEFAULT_LOG_FILE: Final[str] = "sentinel.log"
DEFAULT_MAX_BYTES: Final[int] = 50 * 1024 * 1024  # 50 MB
DEFAULT_BACKUP_COUNT: Final[int] = 10
DEFAULT_LOG_ENCODING: Final[str] = "utf-8"

# ── Structured Field Defaults ─────────────────────────────

DEFAULT_SERVICE_NAME: Final[str] = "sentinel-siem"
DEFAULT_SERVICE_VERSION: Final[str] = "0.1.0"

# ── Noisy Library Loggers ─────────────────────────────────

NOISY_LOGGERS: Final[dict[str, int]] = {
    "uvicorn": 30,      # WARNING
    "uvicorn.error": 30,
    "uvicorn.access": 30,
    "asyncio": 30,
    "httpcore": 30,
    "httpx": 30,
    "sqlalchemy.engine": 30,
    "celery": 20,       # INFO
}
