"""Error catalog for Sentinel SIEM.

Centralized registry of all error codes with their metadata.
Each error code maps to a complete error definition including
title, description, severity, recommended action, and
documentation link.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Final

from app.core.exceptions.codes import (
    AIErrors,
    APIErrors,
    AuthErrors,
    ConfigErrors,
    DatabaseErrors,
    NetworkErrors,
    PluginErrors,
    QueueErrors,
    ReportingErrors,
    SecurityErrors,
    ValidationErrors,
    AssessmentErrors,
    ErrorCode,
)


@dataclass(frozen=True)
class ErrorDefinition:
    """Complete error definition for the catalog.

    Attributes:
        code: The error code string.
        title: Short title for the error.
        description: Detailed description.
        severity: Default severity level.
        category: Error category.
        recommended_action: What the caller should do.
        user_message: User-friendly message.
        documentation_url: Link to documentation.
        retryable: Whether the error is retryable.
        http_status: Default HTTP status code.
    """

    code: str
    title: str
    description: str
    severity: str
    category: str
    recommended_action: str
    user_message: str
    documentation_url: str = ""
    retryable: bool = False
    http_status: int = 500


def _build_catalog() -> dict[str, ErrorDefinition]:
    """Build the complete error catalog."""
    catalog: dict[str, ErrorDefinition] = {}

    definitions = [
        # ── Configuration Errors ──────────────────────────
        ErrorDefinition(
            code="CFG-001",
            title="Configuration file not found",
            description="The specified configuration file does not exist or is not readable.",
            severity="high",
            category="configuration",
            recommended_action="Verify the file path and ensure the file exists.",
            user_message="The configuration file was not found.",
            retryable=False,
            http_status=500,
        ),
        ErrorDefinition(
            code="CFG-002",
            title="Invalid configuration value",
            description="A configuration value does not meet validation requirements.",
            severity="medium",
            category="configuration",
            recommended_action="Check the configuration value against documentation.",
            user_message="A configuration value is invalid.",
            retryable=False,
            http_status=500,
        ),
        ErrorDefinition(
            code="CFG-003",
            title="Missing required configuration",
            description="A required configuration value is not set.",
            severity="high",
            category="configuration",
            recommended_action="Set the required configuration value.",
            user_message="Required configuration is missing.",
            retryable=False,
            http_status=500,
        ),
        ErrorDefinition(
            code="CFG-004",
            title="Configuration parse error",
            description="Failed to parse the configuration file.",
            severity="high",
            category="configuration",
            recommended_action="Verify the configuration file syntax.",
            user_message="The configuration file is invalid.",
            retryable=False,
            http_status=500,
        ),
        ErrorDefinition(
            code="CFG-005",
            title="Environment configuration error",
            description="Configuration is invalid for the current environment.",
            severity="high",
            category="configuration",
            recommended_action="Review environment-specific configuration requirements.",
            user_message="Configuration is invalid for this environment.",
            retryable=False,
            http_status=500,
        ),

        # ── Authentication Errors ─────────────────────────
        ErrorDefinition(
            code="AUTH-001",
            title="Authentication required",
            description="The request requires authentication.",
            severity="medium",
            category="authentication",
            recommended_action="Provide valid authentication credentials.",
            user_message="Please log in to continue.",
            retryable=False,
            http_status=401,
        ),
        ErrorDefinition(
            code="AUTH-002",
            title="Invalid credentials",
            description="The provided credentials are invalid.",
            severity="medium",
            category="authentication",
            recommended_action="Verify username and password.",
            user_message="Invalid username or password.",
            retryable=False,
            http_status=401,
        ),
        ErrorDefinition(
            code="AUTH-003",
            title="Token expired",
            description="The authentication token has expired.",
            severity="low",
            category="authentication",
            recommended_action="Refresh the token or re-authenticate.",
            user_message="Your session has expired. Please log in again.",
            retryable=True,
            http_status=401,
        ),
        ErrorDefinition(
            code="AUTH-004",
            title="Invalid token",
            description="The authentication token is invalid or malformed.",
            severity="medium",
            category="authentication",
            recommended_action="Obtain a new valid token.",
            user_message="Invalid authentication token.",
            retryable=False,
            http_status=401,
        ),
        ErrorDefinition(
            code="AUTH-005",
            title="Account locked",
            description="The account has been locked due to too many failed attempts.",
            severity="high",
            category="authentication",
            recommended_action="Wait for the lockout period or contact support.",
            user_message="Account is locked. Please try again later.",
            retryable=False,
            http_status=401,
        ),

        # ── Database Errors ───────────────────────────────
        ErrorDefinition(
            code="DB-001",
            title="Database connection failed",
            description="Failed to establish a database connection.",
            severity="critical",
            category="database",
            recommended_action="Check database availability and connection settings.",
            user_message="The database is temporarily unavailable.",
            retryable=True,
            http_status=503,
        ),
        ErrorDefinition(
            code="DB-002",
            title="Query execution failed",
            description="A database query failed to execute.",
            severity="high",
            category="database",
            recommended_action="Check query syntax and database state.",
            user_message="A database error occurred.",
            retryable=True,
            http_status=500,
        ),
        ErrorDefinition(
            code="DB-003",
            title="Constraint violation",
            description="A database constraint was violated.",
            severity="medium",
            category="database",
            recommended_action="Check data uniqueness and referential integrity.",
            user_message="The operation violates a data constraint.",
            retryable=False,
            http_status=409,
        ),

        # ── Network Errors ────────────────────────────────
        ErrorDefinition(
            code="NET-001",
            title="Connection refused",
            description="The remote server refused the connection.",
            severity="high",
            category="network",
            recommended_action="Verify the service is running and accessible.",
            user_message="Unable to connect to the service.",
            retryable=True,
            http_status=502,
        ),
        ErrorDefinition(
            code="NET-002",
            title="Network timeout",
            description="The network operation timed out.",
            severity="high",
            category="network",
            recommended_action="Check network connectivity and service health.",
            user_message="The network request timed out.",
            retryable=True,
            http_status=504,
        ),

        # ── AI Errors ─────────────────────────────────────
        ErrorDefinition(
            code="AI-001",
            title="AI provider unavailable",
            description="The AI provider is currently unavailable.",
            severity="high",
            category="ai",
            recommended_action="Try again later or use a different provider.",
            user_message="The AI service is temporarily unavailable.",
            retryable=True,
            http_status=502,
        ),
        ErrorDefinition(
            code="AI-002",
            title="AI rate limit exceeded",
            description="The AI provider rate limit has been exceeded.",
            severity="medium",
            category="ai",
            recommended_action="Wait before retrying or upgrade your plan.",
            user_message="Too many AI requests. Please try again later.",
            retryable=True,
            http_status=429,
        ),

        # ── Plugin Errors ─────────────────────────────────
        ErrorDefinition(
            code="PLUG-001",
            title="Plugin not found",
            description="The specified plugin does not exist.",
            severity="medium",
            category="plugin",
            recommended_action="Verify the plugin ID.",
            user_message="The requested plugin was not found.",
            retryable=False,
            http_status=404,
        ),
        ErrorDefinition(
            code="PLUG-002",
            title="Plugin load failed",
            description="Failed to load the plugin.",
            severity="high",
            category="plugin",
            recommended_action="Check plugin compatibility and dependencies.",
            user_message="Failed to load the plugin.",
            retryable=False,
            http_status=500,
        ),

        # ── Validation Errors ─────────────────────────────
        ErrorDefinition(
            code="VAL-001",
            title="Required field missing",
            description="A required field is missing or empty.",
            severity="low",
            category="validation",
            recommended_action="Provide the required field.",
            user_message="A required field is missing.",
            retryable=False,
            http_status=422,
        ),
        ErrorDefinition(
            code="VAL-002",
            title="Invalid field format",
            description="A field value does not match the expected format.",
            severity="low",
            category="validation",
            recommended_action="Check the field format documentation.",
            user_message="A field has an invalid format.",
            retryable=False,
            http_status=422,
        ),

        # ── API Errors ────────────────────────────────────
        ErrorDefinition(
            code="API-001",
            title="Resource not found",
            description="The requested resource does not exist.",
            severity="low",
            category="api",
            recommended_action="Verify the resource ID.",
            user_message="The requested resource was not found.",
            retryable=False,
            http_status=404,
        ),
        ErrorDefinition(
            code="API-003",
            title="Rate limit exceeded",
            description="Too many requests. Please try again later.",
            severity="medium",
            category="api",
            recommended_action="Wait before retrying.",
            user_message="Too many requests. Please try again later.",
            retryable=True,
            http_status=429,
        ),

        # ── Security Errors ───────────────────────────────
        ErrorDefinition(
            code="SEC-001",
            title="Permission denied",
            description="You do not have permission to perform this action.",
            severity="medium",
            category="security",
            recommended_action="Contact your administrator for access.",
            user_message="You do not have permission to perform this action.",
            retryable=False,
            http_status=403,
        ),
        ErrorDefinition(
            code="SEC-003",
            title="Suspicious activity detected",
            description="Suspicious activity has been detected.",
            severity="critical",
            category="security",
            recommended_action="Contact security team.",
            user_message="Suspicious activity detected. Access denied.",
            retryable=False,
            http_status=403,
        ),
    ]

    for defn in definitions:
        catalog[defn.code] = defn

    return catalog


# Module-level catalog singleton
_CATALOG: Final[dict[str, ErrorDefinition]] = _build_catalog()


def get_error_definition(code: str) -> ErrorDefinition | None:
    """Look up an error definition by code.

    Args:
        code: The error code string (e.g., "CFG-001").

    Returns:
        The ErrorDefinition, or None if not found.
    """
    return _CATALOG.get(code)


def get_all_definitions() -> dict[str, ErrorDefinition]:
    """Return all error definitions.

    Returns:
        Dictionary mapping codes to ErrorDefinitions.
    """
    return dict(_CATALOG)


def get_definitions_by_category(category: str) -> list[ErrorDefinition]:
    """Return all error definitions for a category.

    Args:
        category: The error category.

    Returns:
        List of ErrorDefinitions for the category.
    """
    return [d for d in _CATALOG.values() if d.category == category]
