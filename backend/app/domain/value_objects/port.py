"""Port value object for Sentinel SIEM.

Immutable value object for network ports with validation.
No infrastructure dependencies.

Example:
    port = Port(443)
    well_known = Port(80)
"""

from __future__ import annotations

from dataclasses import dataclass

from app.domain.common.value_object import ValueObject
from app.domain.common.exceptions import ValidationError
from app.domain.common.constants import PORT_MIN, PORT_MAX


@dataclass(frozen=True)
class Port(ValueObject):
    """Immutable value object for network ports.

    Attributes:
        value: The port number.
    """

    value: int

    def __post_init__(self) -> None:
        """Validate the port number."""
        if not isinstance(self.value, int):
            raise ValidationError("Port", "Port must be an integer")

        if self.value < PORT_MIN or self.value > PORT_MAX:
            raise ValidationError(
                "Port",
                f"Port must be between {PORT_MIN} and {PORT_MAX}"
            )

    @property
    def is_well_known(self) -> bool:
        """Check if this is a well-known port (0-1023)."""
        return self.value <= 1023

    @property
    def is_registered(self) -> bool:
        """Check if this is a registered port (1024-49151)."""
        return 1024 <= self.value <= 49151

    @property
    def is_dynamic(self) -> bool:
        """Check if this is a dynamic/private port (49152-65535)."""
        return self.value >= 49152

    @property
    def is_privileged(self) -> bool:
        """Check if this is a privileged port (0-1023)."""
        return self.value < 1024

    def __str__(self) -> str:
        return str(self.value)

    def __repr__(self) -> str:
        return f"Port({self.value})"

    def __lt__(self, other: Port) -> bool:
        if not isinstance(other, Port):
            return NotImplemented
        return self.value < other.value

    def __le__(self, other: Port) -> bool:
        if not isinstance(other, Port):
            return NotImplemented
        return self.value <= other.value

    def __gt__(self, other: Port) -> bool:
        if not isinstance(other, Port):
            return NotImplemented
        return self.value > other.value

    def __ge__(self, other: Port) -> bool:
        if not isinstance(other, Port):
            return NotImplemented
        return self.value >= other.value
