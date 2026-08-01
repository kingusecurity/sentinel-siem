"""Result type for Sentinel SIEM.

Functional error handling without exceptions.
Supports Success, Failure, ValidationError, and DomainError.

Example:
    result = Result.ok(value)
    if result.is_success:
        print(result.value)

    result = Result.fail("Invalid input")
    if result.is_failure:
        print(result.error)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Generic, TypeVar, Union

T = TypeVar("T")
E = TypeVar("E")


@dataclass(frozen=True)
class Success(Generic[T]):
    """Represents a successful operation."""

    value: T

    @property
    def is_success(self) -> bool:
        return True

    @property
    def is_failure(self) -> bool:
        return False

    def __str__(self) -> str:
        return f"Success({self.value!r})"


@dataclass(frozen=True)
class Failure(Generic[E]):
    """Represents a failed operation."""

    error: E

    @property
    def is_success(self) -> bool:
        return False

    @property
    def is_failure(self) -> bool:
        return True

    def __str__(self) -> str:
        return f"Failure({self.error!r})"


@dataclass(frozen=True)
class ValidationErrorResult(Generic[T]):
    """Represents a validation error."""

    field: str
    message: str
    details: dict[str, Any] | None = None

    @property
    def is_success(self) -> bool:
        return False

    @property
    def is_failure(self) -> bool:
        return True

    @property
    def error(self) -> str:
        return f"{self.field}: {self.message}"

    def __str__(self) -> str:
        return f"ValidationError({self.field}: {self.message})"


@dataclass(frozen=True)
class DomainErrorResult(Generic[T]):
    """Represents a domain error."""

    code: str
    message: str
    details: dict[str, Any] | None = None

    @property
    def is_success(self) -> bool:
        return False

    @property
    def is_failure(self) -> bool:
        return True

    def __str__(self) -> str:
        return f"DomainError({self.code}: {self.message})"


# Type alias for Result
Result = Union[Success[T], Failure[str], ValidationErrorResult[T], DomainErrorResult[T]]


class ResultFactory:
    """Factory for creating Result instances."""

    @staticmethod
    def ok(value: T) -> Success[T]:
        """Create a successful result.

        Args:
            value: The successful value.

        Returns:
            A Success instance.
        """
        return Success(value=value)

    @staticmethod
    def fail(error: str) -> Failure[str]:
        """Create a failed result.

        Args:
            error: The error message.

        Returns:
            A Failure instance.
        """
        return Failure(error=error)

    @staticmethod
    def validation_error(field: str, message: str) -> ValidationErrorResult[Any]:
        """Create a validation error result.

        Args:
            field: The field that failed validation.
            message: The validation error message.

        Returns:
            A ValidationErrorResult instance.
        """
        return ValidationErrorResult(field=field, message=message)

    @staticmethod
    def domain_error(code: str, message: str) -> DomainErrorResult[Any]:
        """Create a domain error result.

        Args:
            code: The error code.
            message: The error message.

        Returns:
            A DomainErrorResult instance.
        """
        return DomainErrorResult(code=code, message=message)
