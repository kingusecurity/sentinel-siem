"""Hostname value object for Sentinel SIEM.

Immutable value object for hostnames with validation.
No infrastructure dependencies.

Example:
    hostname = Hostname("web-server-01.example.com")
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.domain.common.value_object import ValueObject
from app.domain.common.exceptions import ValidationError
from app.domain.common.constants import MAX_HOSTNAME_LENGTH


@dataclass(frozen=True)
class Hostname(ValueObject):
    """Immutable value object for hostnames.

    Attributes:
        value: The validated hostname.
    """

    value: str

    def __post_init__(self) -> None:
        """Validate the hostname."""
        if not self.value:
            raise ValidationError("Hostname", "Hostname cannot be empty")

        if len(self.value) > MAX_HOSTNAME_LENGTH:
            raise ValidationError(
                "Hostname",
                f"Hostname exceeds maximum length of {MAX_HOSTNAME_LENGTH}"
            )

        if not self._is_valid_format(self.value):
            raise ValidationError("Hostname", "Invalid hostname format")

        # Normalize to lowercase
        object.__setattr__(self, "value", self.value.lower().strip())

    @staticmethod
    def _is_valid_format(hostname: str) -> bool:
        """Check if the hostname format is valid."""
        pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$'
        return bool(re.match(pattern, hostname))

    @property
    def fqdn(self) -> str:
        """Get the fully qualified domain name."""
        return self.value

    @property
    def domain(self) -> str:
        """Get the domain part (e.g., example.com)."""
        parts = self.value.split(".")
        if len(parts) >= 2:
            return ".".join(parts[-2:])
        return self.value

    @property
    def subdomain(self) -> str:
        """Get the subdomain part (e.g., www)."""
        parts = self.value.split(".")
        if len(parts) > 2:
            return ".".join(parts[:-2])
        return ""

    def __str__(self) -> str:
        return self.value

    def __repr__(self) -> str:
        return f"Hostname('{self.value}')"
