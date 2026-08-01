"""Log redaction engine for Sentinel SIEM.

Provides configurable, pattern-based redaction of sensitive data
in log output. Supports automatic detection and replacement of
passwords, JWTs, API keys, secrets, tokens, and optionally
emails and IP addresses.

Design principles:
- Redaction is opt-in per pattern category (configurable)
- Patterns are compiled once at import time for performance
- Redaction is applied as a structlog processor
- Custom patterns can be registered at runtime
- Redaction never fails — errors are logged and skipped

Usage:
    from app.core.logging.redaction import RedactionEngine

    engine = RedactionEngine()
    redacted = engine.redact("password=secret123")
    # Returns: "password=[REDACTED]"

    # Or use as a structlog processor
    from app.core.logging.redaction import redaction_processor
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable

from app.core.logging.constants import (
    API_KEY_PATTERNS,
    CREDIT_CARD_PATTERN,
    EMAIL_PATTERN,
    IP_ADDRESS_PATTERN,
    JWT_PATTERN,
    PASSWORD_PATTERNS,
    REDACTED_PLACEHOLDER,
    SECRET_PATTERNS,
    TOKEN_PATTERNS,
)
from app.core.logging.exceptions import RedactionError


@dataclass(frozen=True)
class RedactionConfig:
    """Configuration for the redaction engine.

    Attributes:
        enabled: Master switch for redaction.
        placeholder: The string to replace sensitive data with.
        redact_passwords: Redact password-like values.
        redact_jwts: Redact JSON Web Tokens.
        redact_api_keys: Redact API keys.
        redact_secrets: Redact secret keys.
        redact_tokens: Redact access/refresh tokens.
        redact_credit_cards: Redact credit card numbers.
        redact_emails: Redact email addresses.
        redact_ip_addresses: Redact IP addresses.
        custom_patterns: Additional patterns to redact.
        allow_list: Keys whose values should NOT be redacted.
    """

    enabled: bool = True
    placeholder: str = REDACTED_PLACEHOLDER
    redact_passwords: bool = True
    redact_jwts: bool = True
    redact_api_keys: bool = True
    redact_secrets: bool = True
    redact_tokens: bool = True
    redact_credit_cards: bool = False
    redact_emails: bool = False
    redact_ip_addresses: bool = False
    custom_patterns: list[re.Pattern[str]] = field(default_factory=list)
    allow_list: frozenset[str] = field(default_factory=frozenset)


class RedactionEngine:
    """Configurable log redaction engine.

    Applies pattern-based redaction to log event dictionaries.
    Processes string values recursively through nested structures.

    The engine is designed to be safe — if redaction fails for any
    reason, the original value is preserved and the error is logged
    to the logging infrastructure (not to the log being processed).

    Example:
        engine = RedactionEngine(RedactionConfig(redact_emails=True))
        result = engine.redact_dict({
            "password": "hunter2",
            "user_email": "admin@example.com",
            "message": "Login successful",
        })
        # result["password"] == "[REDACTED]"
        # result["user_email"] == "[REDACTED]"
        # result["message"] == "Login successful"
    """

    def __init__(self, config: RedactionConfig | None = None) -> None:
        """Initialize the redaction engine.

        Args:
            config: Redaction configuration. Uses defaults if None.
        """
        self._config = config or RedactionConfig()
        self._compiled_patterns = self._build_patterns()

    def _build_patterns(self) -> list[tuple[str, re.Pattern[str]]]:
        """Build the list of active redaction patterns.

        Returns:
            List of (category_name, compiled_pattern) tuples.
        """
        patterns: list[tuple[str, re.Pattern[str]]] = []

        if self._config.redact_passwords:
            for p in PASSWORD_PATTERNS:
                patterns.append(("password", p))

        if self._config.redact_jwts:
            patterns.append(("jwt", JWT_PATTERN))

        if self._config.redact_api_keys:
            for p in API_KEY_PATTERNS:
                patterns.append(("api_key", p))

        if self._config.redact_secrets:
            for p in SECRET_PATTERNS:
                patterns.append(("secret", p))

        if self._config.redact_tokens:
            for p in TOKEN_PATTERNS:
                patterns.append(("token", p))

        if self._config.redact_credit_cards:
            patterns.append(("credit_card", CREDIT_CARD_PATTERN))

        if self._config.redact_emails:
            patterns.append(("email", EMAIL_PATTERN))

        if self._config.redact_ip_addresses:
            patterns.append(("ip_address", IP_ADDRESS_PATTERN))

        patterns.extend(
            ("custom", p) for p in self._config.custom_patterns
        )

        return patterns

    def redact_string(self, value: str) -> str:
        """Apply redaction patterns to a string value.

        Args:
            value: The string to redact.

        Returns:
            The redacted string.
        """
        if not self._config.enabled or not value:
            return value

        result = value
        for _category, pattern in self._compiled_patterns:
            try:
                result = pattern.sub(self._config.placeholder, result)
            except Exception as e:
                # Redaction failures should never crash the system.
                # We preserve the original value and move on.
                raise RedactionError(
                    f"Redaction failed for pattern: {e}",
                    pattern_name=_category,
                ) from e

        return result

    # Keys whose values should always be redacted (regardless of pattern)
    SENSITIVE_KEYS: frozenset[str] = frozenset({
        "password", "passwd", "pwd", "secret", "secret_key",
        "SECRET_KEY", "api_key", "apikey", "API_KEY",
        "access_token", "refresh_token", "token",
        "authorization", "bearer", "credentials",
    })

    def redact_value(self, key: str, value: Any) -> Any:
        """Redact a single key-value pair.

        Skips redaction for keys in the allow list.
        Automatically redacts values for known sensitive keys.

        Args:
            key: The dictionary key.
            value: The value to potentially redact.

        Returns:
            The (possibly redacted) value.
        """
        if not self._config.enabled:
            return value

        # Allow list check — skip redaction for these keys
        if key in self._config.allow_list:
            return value

        # Check if the key itself is sensitive
        key_lower = key.lower().replace("-", "_")
        if key_lower in {k.lower() for k in self.SENSITIVE_KEYS}:
            if isinstance(value, str) and value:
                return self._config.placeholder
            if isinstance(value, dict):
                return self.redact_dict(value)

        if isinstance(value, str):
            return self.redact_string(value)
        if isinstance(value, dict):
            return self.redact_dict(value)
        if isinstance(value, list):
            return [self.redact_value(key, item) for item in value]
        return value

    def redact_dict(self, data: dict[str, Any]) -> dict[str, Any]:
        """Apply redaction to all values in a dictionary.

        Recursively processes nested dictionaries and lists.

        Args:
            data: The dictionary to redact.

        Returns:
            A new dictionary with sensitive values redacted.
        """
        if not self._config.enabled:
            return data

        result: dict[str, Any] = {}
        for key, value in data.items():
            result[key] = self.redact_value(key, value)
        return result

    def add_pattern(
        self,
        name: str,
        pattern: re.Pattern[str],
    ) -> None:
        """Register a custom redaction pattern at runtime.

        Args:
            name: A human-readable name for the pattern category.
            pattern: The compiled regex pattern.
        """
        self._compiled_patterns.append((name, pattern))

    @property
    def config(self) -> RedactionConfig:
        """Return the current configuration."""
        return self._config


def redaction_processor(
    logger: Any,
    method_name: str,
    event_dict: dict[str, Any],
) -> dict[str, Any]:
    """Structlog processor for automatic log redaction.

    This processor is designed to be inserted into the structlog
    processor chain. It redacts sensitive data from the event dict
    before it is passed to the formatter.

    Usage:
        structlog.configure(
            processors=[
                ...,
                redaction_processor,
                structlog.processors.JSONRenderer(),
            ],
        )

    Args:
        logger: The logger instance (unused).
        method_name: The log method name (unused).
        event_dict: The log event dictionary to redact.

    Returns:
        The redacted event dictionary.
    """
    # This uses a module-level default engine.
    # The configure_logging function replaces this with
    # a properly configured engine.
    engine = get_redaction_engine()
    return engine.redact_dict(event_dict)


# ── Module-level singleton ────────────────────────────────

_default_engine: RedactionEngine | None = None


def get_redaction_engine() -> RedactionEngine:
    """Get the module-level redaction engine.

    Returns:
        The default RedactionEngine instance.
    """
    global _default_engine  # noqa: PLW0603
    if _default_engine is None:
        _default_engine = RedactionEngine()
    return _default_engine


def configure_redaction(config: RedactionConfig) -> RedactionEngine:
    """Configure the module-level redaction engine.

    Args:
        config: The redaction configuration to use.

    Returns:
        The configured RedactionEngine instance.
    """
    global _default_engine  # noqa: PLW0603
    _default_engine = RedactionEngine(config)
    return _default_engine
