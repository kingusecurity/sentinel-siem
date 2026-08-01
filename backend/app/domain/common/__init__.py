"""Domain common building blocks for Sentinel SIEM.

This package provides the foundational abstractions for the domain layer:
- Entity and Aggregate Root base classes
- Value Object base class
- Domain Events
- Strongly typed Identifiers
- Specification Pattern
- Factory Pattern
- Result Type for error handling
- Domain Exceptions

All components are pure Python with zero infrastructure dependencies.
"""

from app.domain.common.entity import Entity
from app.domain.common.aggregate import AggregateRoot
from app.domain.common.value_object import ValueObject
from app.domain.common.domain_event import DomainEvent
from app.domain.common.identifier import Identifier
from app.domain.common.specification import (
    Specification,
    AndSpecification,
    OrSpecification,
    NotSpecification,
)
from app.domain.common.factory import Factory
from app.domain.common.result import (
    Success,
    Failure,
    ValidationErrorResult,
    DomainErrorResult,
    Result,
    ResultFactory,
)
from app.domain.common.money import Money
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
from app.domain.common.constants import (
    DOMAIN_VERSION,
    MAX_NAME_LENGTH,
    MAX_DESCRIPTION_LENGTH,
    RISK_SCORE_MIN,
    RISK_SCORE_MAX,
    RISK_SCORE_LOW,
    RISK_SCORE_MEDIUM,
    RISK_SCORE_HIGH,
    RISK_SCORE_CRITICAL,
    SEVERITY_NONE,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL,
    PORT_MIN,
    PORT_MAX,
)

__all__ = [
    # Core Building Blocks
    "Entity",
    "AggregateRoot",
    "ValueObject",
    "DomainEvent",
    "Identifier",
    # Patterns
    "Specification",
    "AndSpecification",
    "OrSpecification",
    "NotSpecification",
    "Factory",
    "Result",
    "ResultFactory",
    "Success",
    "Failure",
    "ValidationErrorResult",
    "DomainErrorResult",
    "Money",
    # Exceptions
    "DomainError",
    "ValidationError",
    "ValueObjectError",
    "EntityError",
    "AggregateError",
    "NotFoundError",
    "ConcurrencyError",
    "BusinessRuleError",
    # Constants
    "DOMAIN_VERSION",
    "MAX_NAME_LENGTH",
    "MAX_DESCRIPTION_LENGTH",
    "RISK_SCORE_MIN",
    "RISK_SCORE_MAX",
    "RISK_SCORE_LOW",
    "RISK_SCORE_MEDIUM",
    "RISK_SCORE_HIGH",
    "RISK_SCORE_CRITICAL",
    "SEVERITY_NONE",
    "SEVERITY_INFO",
    "SEVERITY_LOW",
    "SEVERITY_MEDIUM",
    "SEVERITY_HIGH",
    "SEVERITY_CRITICAL",
    "PORT_MIN",
    "PORT_MAX",
]
