"""IPAddress value object for Sentinel SIEM.

Immutable value object for IPv4 and IPv6 addresses with validation.
No infrastructure dependencies.

Example:
    ip = IPAddress("192.168.1.1")
    ipv6 = IPAddress("2001:0db8:85a3:0000:0000:8a2e:0370:7334")
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from app.domain.common.value_object import ValueObject
from app.domain.common.exceptions import ValidationError
from app.domain.common.constants import MAX_IP_LENGTH


@dataclass(frozen=True)
class IPAddress(ValueObject):
    """Immutable value object for IP addresses.

    Attributes:
        value: The validated IP address string.
        version: The IP version (4 or 6).
    """

    value: str
    version: int

    def __post_init__(self) -> None:
        """Validate the IP address."""
        if not self.value:
            raise ValidationError("IPAddress", "IP address cannot be empty")

        if len(self.value) > MAX_IP_LENGTH:
            raise ValidationError(
                "IPAddress",
                f"IP address exceeds maximum length of {MAX_IP_LENGTH}"
            )

        try:
            addr = ipaddress.ip_address(self.value)
            object.__setattr__(self, "version", addr.version)
            # Normalize
            object.__setattr__(self, "value", str(addr))
        except ValueError as e:
            raise ValidationError("IPAddress", f"Invalid IP address: {e}") from e

    @property
    def is_ipv4(self) -> bool:
        """Check if this is an IPv4 address."""
        return self.version == 4

    @property
    def is_ipv6(self) -> bool:
        """Check if this is an IPv6 address."""
        return self.version == 6

    @property
    def is_loopback(self) -> bool:
        """Check if this is a loopback address."""
        return ipaddress.ip_address(self.value).is_loopback

    @property
    def is_private(self) -> bool:
        """Check if this is a private address."""
        return ipaddress.ip_address(self.value).is_private

    @property
    def is_multicast(self) -> bool:
        """Check if this is a multicast address."""
        return ipaddress.ip_address(self.value).is_multicast

    def __str__(self) -> str:
        return self.value

    def __repr__(self) -> str:
        return f"IPAddress('{self.value}')"
