"""Strongly typed identifiers for Sentinel SIEM.

Provides type-safe identifiers that prevent primitive obsession.
Each aggregate root has its own identifier type.

Example:
    assessment_id = AssessmentId.generate()
    if assessment_id == AssessmentId(assessment_id.value):
        print("Same assessment")
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import TypeVar

from app.domain.common.exceptions import ValidationError

T = TypeVar("T", bound="Identifier")


@dataclass(frozen=True)
class Identifier:
    """Base class for strongly typed identifiers.

    Provides UUID-based identification with immutability
    and type safety.

    Example:
        class AssessmentId(Identifier):
            pass

        id = AssessmentId.generate()
    """

    value: str

    def __post_init__(self) -> None:
        """Validate the identifier value."""
        if not self.value:
            raise ValidationError("Identifier", "Value cannot be empty")
        try:
            uuid.UUID(self.value)
        except ValueError as e:
            raise ValidationError("Identifier", f"Invalid UUID: {e}") from e

    @classmethod
    def generate(cls: type[T]) -> T:
        """Generate a new unique identifier.

        Returns:
            A new identifier with a generated UUID.
        """
        return cls(str(uuid.uuid4()))

    @classmethod
    def from_value(cls: type[T], value: str) -> T:
        """Create an identifier from a string value.

        Args:
            value: The UUID string.

        Returns:
            A new identifier instance.

        Raises:
            ValidationError: If the value is not a valid UUID.
        """
        return cls(value)

    def __str__(self) -> str:
        return self.value

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}('{self.value}')"
