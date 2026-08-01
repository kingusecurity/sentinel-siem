"""Validator interface for Sentinel SIEM.

Base interface for command validators.
No infrastructure dependencies.

Example:
    class CreateAssessmentValidator(IValidator[CreateAssessmentCommand]):
        def validate(self, command: CreateAssessmentCommand) -> list[str]:
            errors = []
            if not command.name:
                errors.append("Name is required")
            return errors
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Generic, TypeVar

T = TypeVar("T")


class IValidator(ABC, Generic[T]):
    """Interface for validators."""

    @abstractmethod
    def validate(self, request: T) -> list[str]:
        """Validate the request.

        Args:
            request: The request to validate.

        Returns:
            List of validation errors (empty if valid).
        """
        ...

    @property
    def is_valid(self) -> bool:
        """Check if validator is valid (default implementation)."""
        return True


class IAsyncValidator(ABC, Generic[T]):
    """Interface for async validators."""

    @abstractmethod
    async def validate(self, request: T) -> list[str]:
        """Validate the request asynchronously.

        Args:
            request: The request to validate.

        Returns:
            List of validation errors (empty if valid).
        """
        ...


class ValidationResult:
    """Validation result container."""

    def __init__(self) -> None:
        """Initialize the result."""
        self._errors: dict[str, list[str]] = {}

    def add_error(self, field: str, message: str) -> None:
        """Add a validation error.

        Args:
            field: The field name.
            message: The error message.
        """
        if field not in self._errors:
            self._errors[field] = []
        self._errors[field].append(message)

    @property
    def is_valid(self) -> bool:
        """Check if validation passed."""
        return len(self._errors) == 0

    @property
    def errors(self) -> dict[str, list[str]]:
        """Get all errors."""
        return dict(self._errors)

    @property
    def error_count(self) -> int:
        """Get total error count."""
        return sum(len(errors) for errors in self._errors.values())

    def __str__(self) -> str:
        return f"ValidationResult(valid={self.is_valid}, errors={self.error_count})"
