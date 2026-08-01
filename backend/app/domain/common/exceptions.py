"""Domain exceptions for Sentinel SIEM.

Base exception hierarchy for domain violations.
No infrastructure dependencies.
"""

from __future__ import annotations


class DomainError(Exception):
    """Base class for all domain errors."""

    def __init__(self, message: str = "Domain error occurred") -> None:
        self.message = message
        super().__init__(self.message)


class ValidationError(DomainError):
    """Raised when a domain validation fails."""

    def __init__(self, field: str, message: str) -> None:
        self.field = field
        self.message = f"Validation failed for '{field}': {message}"
        super().__init__(self.message)


class ValueObjectError(DomainError):
    """Raised when a value object is invalid."""
    pass


class EntityError(DomainError):
    """Raised when an entity is in an invalid state."""
    pass


class AggregateError(DomainError):
    """Raised when an aggregate invariant is violated."""
    pass


class NotFoundError(DomainError):
    """Raised when a domain object is not found."""

    def __init__(self, object_type: str, object_id: str) -> None:
        self.object_type = object_type
        self.object_id = object_id
        self.message = f"{object_type} with id '{object_id}' not found"
        super().__init__(self.message)


class ConcurrencyError(DomainError):
    """Raised when a concurrent modification is detected."""
    pass


class BusinessRuleError(DomainError):
    """Raised when a business rule is violated."""

    def __init__(self, rule: str, message: str) -> None:
        self.rule = rule
        self.message = f"Business rule '{rule}' violated: {message}"
        super().__init__(self.message)
