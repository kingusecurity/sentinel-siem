"""Specification Pattern base class for Sentinel SIEM.

Encapsulates business rules as composable, testable objects.
Supports AND, OR, NOT operations for complex queries.

Example:
    spec = ActiveAssetSpec() & CriticalFindingSpec()
    if spec.is_satisfied_by(entity):
        print("Entity matches")
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Generic, TypeVar

T = TypeVar("T")


class Specification(ABC, Generic[T]):
    """Base class for specifications.

    Specifications encapsulate business rules as objects that
    can be combined using AND, OR, NOT operations.

    Example:
        class HighRiskSpec(Specification[Finding]):
            def is_satisfied_by(self, finding: Finding) -> bool:
                return finding.risk_score > 75.0
    """

    @abstractmethod
    def is_satisfied_by(self, candidate: T) -> bool:
        """Check if the candidate satisfies this specification.

        Args:
            candidate: The object to check.

        Returns:
            True if the candidate satisfies the specification.
        """
        ...

    def and_(self, other: Specification[T]) -> AndSpecification[T]:
        """Combine with another specification using AND.

        Args:
            other: The other specification.

        Returns:
            A new specification that requires both to be satisfied.
        """
        return AndSpecification(self, other)

    def or_(self, other: Specification[T]) -> OrSpecification[T]:
        """Combine with another specification using OR.

        Args:
            other: The other specification.

        Returns:
            A new specification that requires either to be satisfied.
        """
        return OrSpecification(self, other)

    def not_(self) -> NotSpecification[T]:
        """Negate this specification.

        Returns:
            A new specification that is the negation of this one.
        """
        return NotSpecification(self)

    def __and__(self, other: Specification[T]) -> AndSpecification[T]:
        return self.and_(other)

    def __or__(self, other: Specification[T]) -> OrSpecification[T]:
        return self.or_(other)

    def __invert__(self) -> NotSpecification[T]:
        return self.not_()


class AndSpecification(Specification[T]):
    """Specification that requires both to be satisfied."""

    def __init__(self, left: Specification[T], right: Specification[T]) -> None:
        self._left = left
        self._right = right

    def is_satisfied_by(self, candidate: T) -> bool:
        return self._left.is_satisfied_by(candidate) and self._right.is_satisfied_by(candidate)


class OrSpecification(Specification[T]):
    """Specification that requires either to be satisfied."""

    def __init__(self, left: Specification[T], right: Specification[T]) -> None:
        self._left = left
        self._right = right

    def is_satisfied_by(self, candidate: T) -> bool:
        return self._left.is_satisfied_by(candidate) or self._right.is_satisfied_by(candidate)


class NotSpecification(Specification[T]):
    """Specification that negates another."""

    def __init__(self, spec: Specification[T]) -> None:
        self._spec = spec

    def is_satisfied_by(self, candidate: T) -> bool:
        return not self._spec.is_satisfied_by(candidate)
