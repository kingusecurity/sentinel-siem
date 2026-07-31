"""Custom validators for Sentinel SIEM configuration.

This module provides reusable validation functions for configuration
values. These are used as Pydantic field validators and can be
composed together for complex validation rules.

All validators are pure functions — no side effects, no global state.
They raise ValueError (for Pydantic compatibility) or custom exceptions.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

from app.core.settings.constants import (
    MIN_DB_PASSWORD_LENGTH,
    MIN_JWT_SECRET_KEY_LENGTH,
    MIN_SECRET_KEY_LENGTH,
    VALID_ENVIRONMENTS,
    VALID_LOG_FORMATS,
    VALID_LOG_LEVELS,
)
from app.core.settings.exceptions import (
    InvalidConfigurationError,
    SecretError,
)


def validate_environment(value: str) -> str:
    """Validate that the environment name is recognized.

    Args:
        value: The environment name to validate.

    Returns:
        The validated environment name (lowercased, stripped).

    Raises:
        ValueError: If the environment is not in VALID_ENVIRONMENTS.
    """
    normalized = value.strip().lower()
    if normalized not in VALID_ENVIRONMENTS:
        raise ValueError(
            f"Invalid environment '{value}'. "
            f"Must be one of: {', '.join(VALID_ENVIRONMENTS)}"
        )
    return normalized


def validate_url(value: str, schemes: list[str] | None = None) -> str:
    """Validate that a value is a well-formed URL.

    Args:
        value: The URL string to validate.
        schemes: Allowed URL schemes. Defaults to ["http", "https"].

    Returns:
        The validated URL string.

    Raises:
        ValueError: If the URL is malformed or uses a disallowed scheme.
    """
    if schemes is None:
        schemes = ["http", "https"]

    parsed = urlparse(value)
    if not parsed.scheme:
        raise ValueError(f"URL must include a scheme (e.g., {'/'.join(schemes)}:)")
    if parsed.scheme not in schemes:
        raise ValueError(
            f"URL scheme '{parsed.scheme}' is not allowed. "
            f"Must be one of: {', '.join(schemes)}"
        )
    if not parsed.hostname:
        raise ValueError("URL must include a hostname")
    return value


def validate_database_url(value: str) -> str:
    """Validate a database connection URL.

    Supports postgresql://, postgresql+asyncpg://, and sqlite:// schemes.

    Args:
        value: The database URL to validate.

    Returns:
        The validated database URL.

    Raises:
        ValueError: If the URL is malformed.
    """
    parsed = urlparse(value)
    valid_schemes = [
        "postgresql",
        "postgresql+asyncpg",
        "postgresql+psycopg2",
        "sqlite",
        "sqlite+aiosqlite",
    ]
    if parsed.scheme not in valid_schemes:
        raise ValueError(
            f"Database URL scheme '{parsed.scheme}' is not supported. "
            f"Must be one of: {', '.join(valid_schemes)}"
        )
    if parsed.scheme.startswith("sqlite"):
        return value
    if not parsed.hostname:
        raise ValueError("Database URL must include a hostname")
    if not parsed.path or parsed.path == "/":
        raise ValueError("Database URL must include a database name")
    return value


def validate_redis_url(value: str) -> str:
    """Validate a Redis connection URL.

    Args:
        value: The Redis URL to validate.

    Returns:
        The validated Redis URL.

    Raises:
        ValueError: If the URL is malformed.
    """
    parsed = urlparse(value)
    if parsed.scheme not in ("redis", "rediss"):
        raise ValueError(
            f"Redis URL scheme '{parsed.scheme}' is not supported. "
            f"Must be 'redis' or 'rediss'"
        )
    if not parsed.hostname:
        raise ValueError("Redis URL must include a hostname")
    return value


def validate_port(value: int) -> int:
    """Validate that a port number is within the valid range.

    Args:
        value: The port number to validate.

    Returns:
        The validated port number.

    Raises:
        ValueError: If the port is out of range.
    """
    if not 1 <= value <= 65535:
        raise ValueError(f"Port {value} is out of range. Must be 1-65535")
    return value


def validate_secret_key(value: str, min_length: int = MIN_SECRET_KEY_LENGTH) -> str:
    """Validate that a secret key meets minimum length requirements.

    Args:
        value: The secret key to validate.
        min_length: Minimum required length.

    Returns:
        The validated secret key.

    Raises:
        ValueError: If the key is too short.
    """
    if len(value) < min_length:
        raise ValueError(
            f"Secret key must be at least {min_length} characters. "
            f"Got {len(value)}"
        )
    return value


def validate_jwt_secret(value: str) -> str:
    """Validate JWT secret key security requirements.

    Args:
        value: The JWT secret to validate.

    Returns:
        The validated JWT secret.

    Raises:
        ValueError: If the secret is too short.
    """
    return validate_secret_key(value, MIN_JWT_SECRET_KEY_LENGTH)


def validate_db_password(value: str) -> str:
    """Validate database password meets minimum length.

    Args:
        value: The database password to validate.

    Returns:
        The validated password.

    Raises:
        ValueError: If the password is too short.
    """
    if len(value) < MIN_DB_PASSWORD_LENGTH:
        raise ValueError(
            f"Database password must be at least {MIN_DB_PASSWORD_LENGTH} characters. "
            f"Got {len(value)}"
        )
    return value


def validate_log_level(value: str) -> str:
    """Validate that a log level is recognized.

    Args:
        value: The log level to validate.

    Returns:
        The validated log level (uppercased).

    Raises:
        ValueError: If the log level is not recognized.
    """
    normalized = value.strip().upper()
    if normalized not in VALID_LOG_LEVELS:
        raise ValueError(
            f"Invalid log level '{value}'. "
            f"Must be one of: {', '.join(VALID_LOG_LEVELS)}"
        )
    return normalized


def validate_log_format(value: str) -> str:
    """Validate that a log format is recognized.

    Args:
        value: The log format to validate.

    Returns:
        The validated log format (lowercased).

    Raises:
        ValueError: If the format is not recognized.
    """
    normalized = value.strip().lower()
    if normalized not in VALID_LOG_FORMATS:
        raise ValueError(
            f"Invalid log format '{value}'. "
            f"Must be one of: {', '.join(VALID_LOG_FORMATS)}"
        )
    return normalized


def validate_file_path(value: str | None) -> str | None:
    """Validate that a file path exists (if provided).

    This only validates the path string format, not existence.
    Use validate_file_exists() for actual existence checks.

    Args:
        value: The file path to validate.

    Returns:
        The validated file path, or None if empty.

    Raises:
        ValueError: If the path contains invalid characters.
    """
    if value is None or not value.strip():
        return None
    path = Path(value)
    # Basic path safety checks
    if ".." in path.parts:
        raise ValueError("File path must not contain '..' components")
    return str(path)


def validate_cors_origins(value: str | list[str]) -> list[str]:
    """Validate CORS origin URLs.

    Args:
        value: A JSON array string or list of origin URLs.

    Returns:
        List of validated origin URLs.

    Raises:
        ValueError: If any origin is malformed.
    """
    import json

    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            if not isinstance(parsed, list):
                raise ValueError("CORS origins must be a JSON array")
            origins = parsed
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid CORS origins JSON: {e}") from e
    else:
        origins = value

    validated: list[str] = []
    for origin in origins:
        if not isinstance(origin, str):
            raise ValueError(f"CORS origin must be a string, got {type(origin)}")
        parsed = urlparse(origin)
        if parsed.scheme not in ("http", "https", "ws", "wss"):
            raise ValueError(
                f"CORS origin scheme '{parsed.scheme}' is not allowed. "
                f"Must be http, https, ws, or wss"
            )
        validated.append(origin)
    return validated


def validate_rate_limit(value: str) -> str:
    """Validate a rate limit string format.

    Format: "{count}/{period}" where period is second, minute, hour, or day.

    Args:
        value: The rate limit string to validate.

    Returns:
        The validated rate limit string.

    Raises:
        ValueError: If the format is invalid.
    """
    pattern = r"^\d+/(second|minute|hour|day)$"
    if not re.match(pattern, value):
        raise ValueError(
            f"Invalid rate limit format '{value}'. "
            f"Must be '{{count}}/{{period}}' where period is "
            f"second, minute, hour, or day"
        )
    return value
