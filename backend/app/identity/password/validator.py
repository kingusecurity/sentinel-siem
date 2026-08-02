"""Password Validator for Sentinel SIEM.

Validates passwords against security policies.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.identity.password.policy import PasswordPolicy, PolicyResult


class PasswordValidator:
    """Validates passwords against security policies.

    Example:
        validator = PasswordValidator(policy)
        result = validator.validate("password123")
        if not result.is_valid:
            print(result.errors)
    """

    def __init__(self, policy: PasswordPolicy | None = None) -> None:
        """Initialize password validator.

        Args:
            policy: Password policy to validate against.
        """
        self._policy = policy or PasswordPolicy()

    def validate(
        self,
        password: str,
        user_context: dict | None = None,
    ) -> PolicyResult:
        """Validate a password against policy.

        Args:
            password: Password to validate.
            user_context: User context for context-aware validation.

        Returns:
            Validation result.
        """
        errors = []
        warnings = []
        context = user_context or {}

        # Minimum length
        if len(password) < self._policy.min_length:
            errors.append(
                f"Password must be at least {self._policy.min_length} characters"
            )

        # Maximum length
        if self._policy.max_length and len(password) > self._policy.max_length:
            errors.append(
                f"Password must be at most {self._policy.max_length} characters"
            )

        # Complexity requirements
        if self._policy.require_uppercase and not re.search(r"[A-Z]", password):
            errors.append("Password must contain at least one uppercase letter")

        if self._policy.require_lowercase and not re.search(r"[a-z]", password):
            errors.append("Password must contain at least one lowercase letter")

        if self._policy.require_digit and not re.search(r"\d", password):
            errors.append("Password must contain at least one digit")

        if self._policy.require_special and not re.search(
            r"[!@#$%^&*(),.?\":{}|<>]", password
        ):
            errors.append("Password must contain at least one special character")

        # Check for common patterns
        if self._policy.check_common_patterns:
            common_patterns = [
                r"(.)\1{2,}",  # Repeated characters
                r"(012|123|234|345|456|567|678|789|890)",  # Sequential numbers
                r"(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)",  # Sequential letters
            ]
            for pattern in common_patterns:
                if re.search(pattern, password.lower()):
                    warnings.append("Password contains a common pattern")

        # Check against user context
        if context:
            email = context.get("email", "")
            username = context.get("username", "")
            full_name = context.get("full_name", "")

            if email and email.lower() in password.lower():
                errors.append("Password must not contain your email address")

            if username and username.lower() in password.lower():
                errors.append("Password must not contain your username")

            if full_name:
                name_parts = full_name.lower().split()
                for part in name_parts:
                    if len(part) > 2 and part in password.lower():
                        errors.append("Password must not contain your name")
                        break

        return PolicyResult(
            is_valid=len(errors) == 0,
            errors=errors,
            warnings=warnings,
            score=self._calculate_score(password),
        )

    def _calculate_score(self, password: str) -> int:
        """Calculate password strength score (0-100).

        Args:
            password: Password to score.

        Returns:
            Strength score.
        """
        score = 0

        # Length score
        score += min(len(password) * 4, 40)

        # Complexity score
        if re.search(r"[A-Z]", password):
            score += 10
        if re.search(r"[a-z]", password):
            score += 10
        if re.search(r"\d", password):
            score += 10
        if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
            score += 15

        # Variety bonus
        unique_chars = len(set(password))
        score += min(unique_chars * 2, 15)

        return min(score, 100)
