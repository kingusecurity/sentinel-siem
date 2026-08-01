"""Email value object for Sentinel SIEM.

Immutable value object for email addresses with validation.
No infrastructure dependencies.

Example:
    email = Email("user@example.com")
    same_email = Email("user@example.com")
    assert email == same_email
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.domain.common.value_object import ValueObject
from app.domain.common.exceptions import ValidationError
from app.domain.common.constants import MAX_EMAIL_LENGTH


@dataclass(frozen=True)
class Email(ValueObject):
    """Immutable value object for email addresses.

    Attributes:
        value: The normalized email address.
    """

    value: str

    def __post_init__(self) -> None:
        """Validate the email address."""
        if not self.value:
            raise ValidationError("Email", "Email address cannot be empty")

        if len(self.value) > MAX_EMAIL_LENGTH:
            raise ValidationError(
                "Email",
                f"Email address exceeds maximum length of {MAX_EMAIL_LENGTH}"
            )

        if not self._is_valid_format(self.value):
            raise ValidationError("Email", "Invalid email format")

        # Normalize to lowercase
        object.__setattr__(self, "value", self.value.lower().strip())

    @staticmethod
    def _is_valid_format(email: str) -> bool:
        """Check if the email format is valid."""
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return bool(re.match(pattern, email))

    @property
    def local_part(self) -> str:
        """Get the local part (before @)."""
        return self.value.split("@")[0]

    @property
    def domain(self) -> str:
        """Get the domain part (after @)."""
        return self.value.split("@")[1]

    def __str__(self) -> str:
        return self.value

    def __repr__(self) -> str:
        return f"Email('{self.value}')"
