"""Domain exceptions for Sentinel SIEM.

Exceptions representing domain-level business rule violations
and entity-specific errors. These are raised by domain logic
and represent invalid states that the application must handle.

Domain exceptions are part of the core business logic and
should be framework-independent.
"""

from __future__ import annotations

from typing import Any

from app.core.exceptions.base import ErrorContext, SentinelException
from app.core.exceptions.codes import AssessmentErrors, ReportingErrors
from app.core.exceptions.constants import Category, Severity


class DomainException(SentinelException):
    """Base class for all domain exceptions.

    Domain exceptions represent business rule violations or
    invalid entity states. They are raised by domain logic
    and are framework-independent.
    """

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        user_message: str | None = None,
        severity: str = Severity.MEDIUM,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            user_message=user_message,
            severity=severity,
            category=Category.DOMAIN,
            context=context,
            cause=cause,
            **kwargs,
        )


# ── Entity Exceptions ────────────────────────────────────

class EntityNotFoundError(DomainException):
    """Raised when a requested entity does not exist."""

    def __init__(
        self,
        entity_type: str,
        entity_id: str,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._entity_type = entity_type
        self._entity_id = entity_id
        super().__init__(
            f"{entity_type} with ID '{entity_id}' not found",
            error_code="DOM-001",
            user_message=user_message or f"The {entity_type.lower()} was not found.",
            severity=Severity.LOW,
            context=context,
            retryable=False,
            http_status=404,
            **kwargs,
        )

    @property
    def entity_type(self) -> str:
        """Return the entity type."""
        return self._entity_type

    @property
    def entity_id(self) -> str:
        """Return the entity ID."""
        return self._entity_id

    def to_dict(self) -> dict[str, Any]:
        result = super().to_dict()
        result["error"]["entity"] = {
            "type": self._entity_type,
            "id": self._entity_id,
        }
        return result


class EntityAlreadyExistsError(DomainException):
    """Raised when attempting to create a duplicate entity."""

    def __init__(
        self,
        entity_type: str,
        identifier: str,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._entity_type = entity_type
        self._identifier = identifier
        super().__init__(
            f"{entity_type} with identifier '{identifier}' already exists",
            error_code="DOM-002",
            user_message=user_message or f"A {entity_type.lower()} with this identifier already exists.",
            severity=Severity.LOW,
            context=context,
            retryable=False,
            http_status=409,
            **kwargs,
        )

    @property
    def entity_type(self) -> str:
        return self._entity_type

    @property
    def identifier(self) -> str:
        return self._identifier


class InvalidEntityStateError(DomainException):
    """Raised when an entity is in an invalid state for the operation."""

    def __init__(
        self,
        entity_type: str,
        current_state: str,
        required_state: str,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._entity_type = entity_type
        self._current_state = current_state
        self._required_state = required_state
        super().__init__(
            f"{entity_type} is in state '{current_state}' but requires '{required_state}'",
            error_code="DOM-003",
            user_message=user_message or f"The {entity_type.lower()} cannot be modified in its current state.",
            severity=Severity.MEDIUM,
            context=context,
            retryable=False,
            http_status=409,
            **kwargs,
        )

    @property
    def current_state(self) -> str:
        return self._current_state

    @property
    def required_state(self) -> str:
        return self._required_state


class BusinessRuleViolationError(DomainException):
    """Raised when a business rule is violated."""

    def __init__(
        self,
        rule_name: str,
        message: str,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._rule_name = rule_name
        super().__init__(
            f"Business rule '{rule_name}' violated: {message}",
            error_code="DOM-004",
            user_message=user_message or f"Operation violates business rule: {rule_name}.",
            severity=Severity.MEDIUM,
            context=context,
            retryable=False,
            http_status=400,
            **kwargs,
        )

    @property
    def rule_name(self) -> str:
        return self._rule_name


# ── Assessment Exceptions ────────────────────────────────

class AssessmentNotFoundError(DomainException):
    """Raised when an assessment is not found."""

    def __init__(
        self,
        assessment_id: str,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._assessment_id = assessment_id
        super().__init__(
            f"Assessment '{assessment_id}' not found",
            error_code=AssessmentErrors.NOT_FOUND.code,
            user_message="The requested assessment was not found.",
            severity=Severity.MEDIUM,
            context=context,
            retryable=False,
            http_status=404,
            **kwargs,
        )

    @property
    def assessment_id(self) -> str:
        return self._assessment_id


class AssessmentExecutionError(DomainException):
    """Raised when an assessment fails during execution."""

    def __init__(
        self,
        assessment_id: str,
        reason: str = "",
        *,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._assessment_id = assessment_id
        super().__init__(
            f"Assessment '{assessment_id}' execution failed: {reason}",
            error_code=AssessmentErrors.EXECUTION_FAILED.code,
            user_message="The assessment failed to complete. Please try again.",
            severity=Severity.HIGH,
            context=context,
            cause=cause,
            retryable=True,
            http_status=500,
            **kwargs,
        )

    @property
    def assessment_id(self) -> str:
        return self._assessment_id


# ── Reporting Exceptions ─────────────────────────────────

class ReportGenerationError(DomainException):
    """Raised when report generation fails."""

    def __init__(
        self,
        report_type: str,
        reason: str = "",
        *,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._report_type = report_type
        super().__init__(
            f"Report generation failed for type '{report_type}': {reason}",
            error_code=ReportingErrors.GENERATION_FAILED.code,
            user_message="Failed to generate the report. Please try again.",
            severity=Severity.MEDIUM,
            context=context,
            cause=cause,
            retryable=True,
            http_status=500,
            **kwargs,
        )

    @property
    def report_type(self) -> str:
        return self._report_type


class ReportNotFoundError(DomainException):
    """Raised when a report template is not found."""

    def __init__(
        self,
        template_id: str,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._template_id = template_id
        super().__init__(
            f"Report template '{template_id}' not found",
            error_code=ReportingErrors.TEMPLATE_NOT_FOUND.code,
            user_message="The requested report template was not found.",
            severity=Severity.MEDIUM,
            context=context,
            retryable=False,
            http_status=404,
            **kwargs,
        )

    @property
    def template_id(self) -> str:
        return self._template_id
