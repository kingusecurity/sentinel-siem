"""MACAddress value object for Sentinel SIEM.

Immutable value object for MAC addresses with validation.
No infrastructure dependencies.

Example:
    mac = MACAddress("00:1B:44:11:3A:B7")
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.domain.common.value_object import ValueObject
from app.domain.common.exceptions import ValidationError
from app.domain.common.constants import MAX_MAC_LENGTH


@dataclass(frozen=True)
class MACAddress(ValueObject):
    """Immutable value object for MAC addresses.

    Attributes:
        value: The normalized MAC address (XX:XX:XX:XX:XX:XX).
    """

    value: str

    def __post_init__(self) -> None:
        """Validate the MAC address."""
        if not self.value:
            raise ValidationError("MACAddress", "MAC address cannot be empty")

        if len(self.value) > MAX_MAC_LENGTH:
            raise ValidationError(
                "MACAddress",
                f"MAC address exceeds maximum length of {MAX_MAC_LENGTH}"
            )

        if not self._is_valid_format(self.value):
            raise ValidationError("MACAddress", "Invalid MAC address format")

        # Normalize to uppercase with colons
        normalized = self.value.upper().replace("-", ":").replace(".", ":")
        object.__setattr__(self, "value", normalized)

    @staticmethod
    def _is_valid_format(mac: str) -> bool:
        """Check if the MAC address format is valid."""
        # Accept formats: XX:XX:XX:XX:XX:XX, XX-XX-XX-XX-XX-XX, XXXX.XXXX.XXXX
        pattern = r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$|^[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}$'
        return bool(re.match(pattern, mac))

    @property
    def octets(self) -> tuple[str, str, str, str, str, str]:
        """Get the MAC address as a tuple of octets."""
        parts = self.value.split(":")
        return tuple(parts)  # type: ignore

    @property
    def vendor_prefix(self) -> str:
        """Get the OUI (vendor) prefix."""
        return self.value[:8]

    def __str__(self) -> str:
        return self.value

    def __repr__(self) -> str:
        return f"MACAddress('{self.value}')"
