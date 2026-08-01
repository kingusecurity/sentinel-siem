"""Application Result type for Sentinel SIEM.

Functional error handling for application operations.
No infrastructure dependencies.

Example:
    result = Result.ok(dto)
    if result.is_success:
        return result.value

    result = Result.fail("Invalid input")
    if result.is_failure:
        raise ApplicationError(result.error)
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


@dataclass(frozen=True)
class Failure(Generic[E]):
    """Represents a failed operation."""

    error: E
    details: dict[str, Any] | None = None

    @property
    def is_success(self) -> bool:
        return False

    @property
    def is_failure(self) -> bool:
        return True


# Type alias for Result
Result = Union[Success[T], Failure[str]]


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
    def fail(error: str, details: dict[str, Any] | None = None) -> Failure[str]:
        """Create a failed result.

        Args:
            error: The error message.
            details: Optional error details.

        Returns:
            A Failure instance.
        """
        return Failure(error=error, details=details)

    @staticmethod
    def from_exception(exc: Exception) -> Failure[str]:
        """Create a failure result from an exception.

        Args:
            exc: The exception.

        Returns:
            A Failure instance.
        """
        return Failure(error=str(exc), details={"exception_type": type(exc).__name__})
