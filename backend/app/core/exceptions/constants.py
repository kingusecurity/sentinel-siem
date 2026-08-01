"""Exception constants for Sentinel SIEM.

Defines error severity levels, categories, log levels, and
structural constants for the exception handling framework.

These constants are NOT configurable — they represent hard limits
and protocol definitions for the error management system.
"""

from __future__ import annotations

from typing import Final


# ── Error Severity ────────────────────────────────────────

class Severity:
    """Error severity levels.

    Severity indicates the impact and urgency of an error.
    It drives alerting, escalation, and response prioritization.
    """

    LOW: Final[str] = "low"
    """Low severity — informational, no immediate action needed."""

    MEDIUM: Final[str] = "medium"
    """Medium severity — degraded functionality, investigation needed."""

    HIGH: Final[str] = "high"
    """High severity — significant impact, immediate attention needed."""

    CRITICAL: Final[str] = "critical"
    """Critical severity — system-wide impact, emergency response."""

    @classmethod
    def values(cls) -> frozenset[str]:
        """Return all valid severity levels."""
        return frozenset({cls.LOW, cls.MEDIUM, cls.HIGH, cls.CRITICAL})

    @classmethod
    def from_str(cls, value: str) -> str:
        """Parse a severity string.

        Args:
            value: The severity string.

        Returns:
            The normalized severity level.

        Raises:
            ValueError: If the severity is not recognized.
        """
        normalized = value.strip().lower()
        if normalized not in cls.values():
            raise ValueError(
                f"Invalid severity '{value}'. "
                f"Must be one of: {', '.join(sorted(cls.values()))}"
            )
        return normalized


# ── Error Category ────────────────────────────────────────

class Category:
    """Error category namespaces.

    Categories group errors by their domain or concern.
    Each category has a prefix used in error codes.
    """

    DOMAIN: Final[str] = "domain"
    APPLICATION: Final[str] = "application"
    INFRASTRUCTURE: Final[str] = "infrastructure"
    VALIDATION: Final[str] = "validation"
    CONFIGURATION: Final[str] = "configuration"
    SECURITY: Final[str] = "security"
    PLUGIN: Final[str] = "plugin"
    QUEUE: Final[str] = "queue"
    AI: Final[str] = "ai"
    API: Final[str] = "api"
    DATABASE: Final[str] = "database"
    NETWORK: Final[str] = "network"
    AUTHENTICATION: Final[str] = "authentication"
    AUTHORIZATION: Final[str] = "authorization"
    REPORTING: Final[str] = "reporting"
    ASSESSMENT: Final[str] = "assessment"
    SCANNER: Final[str] = "scanner"
    INTEGRATION: Final[str] = "integration"

    @classmethod
    def values(cls) -> frozenset[str]:
        """Return all valid categories."""
        return frozenset({
            cls.DOMAIN, cls.APPLICATION, cls.INFRASTRUCTURE,
            cls.VALIDATION, cls.CONFIGURATION, cls.SECURITY,
            cls.PLUGIN, cls.QUEUE, cls.AI, cls.API,
            cls.DATABASE, cls.NETWORK, cls.AUTHENTICATION,
            cls.AUTHORIZATION, cls.REPORTING, cls.ASSESSMENT,
            cls.SCANNER, cls.INTEGRATION,
        })


# ── Error Code Prefixes ──────────────────────────────────

class CodePrefix:
    """Error code prefixes mapped to categories.

    Each prefix is a 3-4 character abbreviation used in
    structured error codes (e.g., CFG-001, AUTH-001).
    """

    # Core infrastructure
    CFG: Final[str] = "CFG"
    AUTH: Final[str] = "AUTH"
    DB: Final[str] = "DB"
    NET: Final[str] = "NET"
    INF: Final[str] = "INF"

    # Application domain
    DOM: Final[str] = "DOM"
    APP: Final[str] = "APP"
    API: Final[str] = "API"
    VAL: Final[str] = "VAL"

    # Feature domains
    AI: Final[str] = "AI"
    PLUG: Final[str] = "PLUG"
    QUEUE: Final[str] = "QUEUE"
    REP: Final[str] = "REP"
    SCAN: Final[str] = "SCAN"

    # Security
    SEC: Final[str] = "SEC"
    ACCT: Final[str] = "ACCT"

    # Integration
    INT: Final[str] = "INT"

    @classmethod
    def values(cls) -> frozenset[str]:
        """Return all valid prefixes."""
        return frozenset({
            cls.CFG, cls.AUTH, cls.DB, cls.NET, cls.INF,
            cls.DOM, cls.APP, cls.API, cls.VAL,
            cls.AI, cls.PLUG, cls.QUEUE, cls.REP, cls.SCAN,
            cls.SEC, cls.ACCT, cls.INT,
        })


# ── Log Level Mapping ────────────────────────────────────

class ExceptionLogLevel:
    """Default log levels for exception categories.

    Determines the logging level when an exception is caught
    and logged by the framework.
    """

    DEBUG: Final[str] = "debug"
    INFO: Final[str] = "info"
    WARNING: Final[str] = "warning"
    ERROR: Final[str] = "error"
    CRITICAL: Final[str] = "critical"

    # Category → default log level mapping
    DEFAULTS: Final[dict[str, str]] = {
        Category.VALIDATION: DEBUG,
        Category.APPLICATION: WARNING,
        Category.DOMAIN: WARNING,
        Category.INFRASTRUCTURE: ERROR,
        Category.CONFIGURATION: ERROR,
        Category.SECURITY: CRITICAL,
        Category.PLUGIN: WARNING,
        Category.QUEUE: ERROR,
        Category.AI: WARNING,
        Category.API: WARNING,
        Category.DATABASE: ERROR,
        Category.NETWORK: ERROR,
        Category.AUTHENTICATION: WARNING,
        Category.AUTHORIZATION: WARNING,
    }


# ── HTTP Status Mapping ──────────────────────────────────

class HttpStatus:
    """HTTP status codes mapped to error categories.

    Used for RFC 7807 Problem Details and API responses.
    """

    BAD_REQUEST: Final[int] = 400
    UNAUTHORIZED: Final[int] = 401
    FORBIDDEN: Final[int] = 403
    NOT_FOUND: Final[int] = 404
    CONFLICT: Final[int] = 409
    UNPROCESSABLE_ENTITY: Final[int] = 422
    TOO_MANY_REQUESTS: Final[int] = 429
    INTERNAL_SERVER_ERROR: Final[int] = 500
    BAD_GATEWAY: Final[int] = 502
    SERVICE_UNAVAILABLE: Final[int] = 503
    GATEWAY_TIMEOUT: Final[int] = 504

    # Category → default HTTP status
    DEFAULTS: Final[dict[str, int]] = {
        Category.VALIDATION: UNPROCESSABLE_ENTITY,
        Category.APPLICATION: INTERNAL_SERVER_ERROR,
        Category.DOMAIN: BAD_REQUEST,
        Category.INFRASTRUCTURE: INTERNAL_SERVER_ERROR,
        Category.CONFIGURATION: INTERNAL_SERVER_ERROR,
        Category.SECURITY: FORBIDDEN,
        Category.PLUGIN: INTERNAL_SERVER_ERROR,
        Category.QUEUE: SERVICE_UNAVAILABLE,
        Category.AI: BAD_GATEWAY,
        Category.API: BAD_REQUEST,
        Category.DATABASE: INTERNAL_SERVER_ERROR,
        Category.NETWORK: BAD_GATEWAY,
        Category.AUTHENTICATION: UNAUTHORIZED,
        Category.AUTHORIZATION: FORBIDDEN,
    }


# ── Retry Constants ──────────────────────────────────────

class RetryPolicy:
    """Default retry policies for error categories."""

    NEVER: Final[str] = "never"
    ALWAYS: Final[str] = "always"
    ON_TIMEOUT: Final[str] = "on_timeout"
    ON_CONNECTION: Final[str] = "on_connection"
    ON_5XX: Final[str] = "on_5xx"

    # Default retry policies by category
    DEFAULTS: Final[dict[str, str]] = {
        Category.VALIDATION: NEVER,
        Category.APPLICATION: NEVER,
        Category.DOMAIN: NEVER,
        Category.INFRASTRUCTURE: ON_CONNECTION,
        Category.CONFIGURATION: NEVER,
        Category.SECURITY: NEVER,
        Category.PLUGIN: ON_CONNECTION,
        Category.QUEUE: ALWAYS,
        Category.AI: ON_TIMEOUT,
        Category.API: ON_CONNECTION,
        Category.DATABASE: ON_CONNECTION,
        Category.NETWORK: ON_CONNECTION,
        Category.AUTHENTICATION: NEVER,
        Category.AUTHORIZATION: NEVER,
    }


# ── Structural Constants ─────────────────────────────────

MAX_ERROR_MESSAGE_LENGTH: Final[int] = 1000
"""Maximum length for error messages in responses."""

MAX_USER_MESSAGE_LENGTH: Final[int] = 500
"""Maximum length for user-friendly messages."""

MAX_TECHNICAL_DETAILS_LENGTH: Final[int] = 5000
"""Maximum length for technical details."""

MAX_CONTEXT_DEPTH: Final[int] = 10
"""Maximum depth for nested context dictionaries."""

MAX_CAUSE_CHAIN_LENGTH: Final[int] = 5
"""Maximum depth for exception cause chains."""
