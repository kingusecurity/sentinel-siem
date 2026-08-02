"""Password Policy for Sentinel SIEM.

Password policy configuration and enforcement.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class PolicyResult:
    """Password policy validation result.

    Attributes:
        is_valid: Whether password meets policy.
        errors: List of policy violations.
        warnings: List of warnings.
        score: Password strength score (0-100).
    """

    is_valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    score: int = 0

    @property
    def error_count(self) -> int:
        """Get number of errors."""
        return len(self.errors)

    @property
    def warning_count(self) -> int:
        """Get number of warnings."""
        return len(self.warnings)


@dataclass
class PasswordPolicy:
    """Password policy configuration.

    Defines password requirements and constraints.

    Attributes:
        min_length: Minimum password length.
        max_length: Maximum password length (None = no limit).
        require_uppercase: Require at least one uppercase letter.
        require_lowercase: Require at least one lowercase letter.
        require_digit: Require at least one digit.
        require_special: Require at least one special character.
        min_unique_chars: Minimum unique characters.
        check_common_patterns: Check for common weak patterns.
        check_breach_database: Check against breach database (future).
        history_count: Number of previous passwords to remember.
        max_age_days: Maximum password age in days (0 = no expiration).
        min_age_days: Minimum age before password can be changed.
    """

    min_length: int = 12
    max_length: int | None = 128
    require_uppercase: bool = True
    require_lowercase: bool = True
    require_digit: bool = True
    require_special: bool = True
    min_unique_chars: int = 8
    check_common_patterns: bool = True
    check_breach_database: bool = False
    history_count: int = 12
    max_age_days: int = 90
    min_age_days: int = 1

    @classmethod
    def minimal(cls) -> PasswordPolicy:
        """Create minimal policy for development.

        Returns:
            Minimal password policy.
        """
        return cls(
            min_length=8,
            require_uppercase=False,
            require_lowercase=True,
            require_digit=True,
            require_special=False,
            min_unique_chars=4,
            check_common_patterns=False,
            history_count=0,
            max_age_days=0,
        )

    @classmethod
    def strict(cls) -> PasswordPolicy:
        """Create strict policy for high security.

        Returns:
            Strict password policy.
        """
        return cls(
            min_length=16,
            max_length=128,
            require_uppercase=True,
            require_lowercase=True,
            require_digit=True,
            require_special=True,
            min_unique_chars=12,
            check_common_patterns=True,
            check_breach_database=True,
            history_count=24,
            max_age_days=60,
            min_age_days=1,
        )

    @classmethod
    def from_config(cls, config: dict[str, Any]) -> PasswordPolicy:
        """Create policy from configuration.

        Args:
            config: Configuration dictionary.

        Returns:
            Password policy.
        """
        return cls(
            min_length=config.get("min_length", 12),
            max_length=config.get("max_length"),
            require_uppercase=config.get("require_uppercase", True),
            require_lowercase=config.get("require_lowercase", True),
            require_digit=config.get("require_digit", True),
            require_special=config.get("require_special", True),
            min_unique_chars=config.get("min_unique_chars", 8),
            check_common_patterns=config.get("check_common_patterns", True),
            check_breach_database=config.get("check_breach_database", False),
            history_count=config.get("history_count", 12),
            max_age_days=config.get("max_age_days", 90),
            min_age_days=config.get("min_age_days", 1),
        )
