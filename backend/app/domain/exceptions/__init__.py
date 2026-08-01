"""Domain exceptions for Sentinel SIEM.

Business rule violations and domain errors.
No infrastructure dependencies.
"""

from app.domain.common.exceptions import (
    DomainError,
    ValidationError,
    ValueObjectError,
    EntityError,
    AggregateError,
    NotFoundError,
    ConcurrencyError,
    BusinessRuleError,
)

__all__ = [
    "DomainError",
    "ValidationError",
    "ValueObjectError",
    "EntityError",
    "AggregateError",
    "NotFoundError",
    "ConcurrencyError",
    "BusinessRuleError",
]
