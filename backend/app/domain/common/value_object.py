"""Value Object base class for Sentinel SIEM.

Immutable value objects that are equal when their attributes are equal.
No identity, only properties.

Example:
    email = Email("user@example.com")
    same_email = Email("user@example.com")
    assert email == same_email
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ValueObject:
    """Base class for immutable value objects.

    Value objects are:
    - Immutable (frozen dataclass)
    - Equal when their attributes are equal
    - Replaceable (not modifiable)
    - Self-validating

    Example:
        @dataclass(frozen=True)
        class Money(ValueObject):
            amount: Decimal
            currency: str
    """

    def __eq__(self, other: Any) -> bool:
        """Check equality based on type and attributes."""
        if other is None:
            return False
        if not isinstance(other, type(self)):
            return NotImplemented
        return self.__dict__ == other.__dict__

    def __hash__(self) -> int:
        """Generate hash from all attributes."""
        return hash(tuple(sorted(self.__dict__.items())))

    def __str__(self) -> str:
        """Human-readable string representation."""
        attrs = ", ".join(f"{k}={v!r}" for k, v in self.__dict__.items())
        return f"{self.__class__.__name__}({attrs})"

    def __repr__(self) -> str:
        """Developer-friendly string representation."""
        return self.__str__()

    def replace(self, **changes: Any) -> ValueObject:
        """Create a new instance with changed attributes.

        Args:
            **changes: Attribute name-value pairs to change.

        Returns:
            A new value object with the changes applied.
        """
        from dataclasses import replace as dataclass_replace
        return dataclass_replace(self, **changes)  # type: ignore
