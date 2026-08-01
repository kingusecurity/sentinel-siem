"""Validation exceptions for Sentinel SIEM.

Exceptions representing input validation failures. These are
raised by validators, schemas, and domain invariants. They
carry structured field-level error details suitable for
RFC 7807 Problem Details responses.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.core.exceptions.base import ErrorContext, SentinelException
from app.core.exceptions.constants import Category, Severity


@dataclass(frozen=True)
class FieldError:
    """Structured field validation error.

    Attributes:
        field: The field name (dot-notation for nested fields).
        message: The validation error message.
        code: The validation error code.
        rejected_value: The value that was rejected.
    """

    field: str
    message: str
    code: str = "invalid"
    rejected_value: Any = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        result: dict[str, Any] = {
            "field": self.field,
            "message": self.message,
            "code": self.code,
        }
        if self.rejected_value is not None:
            # Sanitize sensitive values
            if any(
                kw in self.field.lower()
                for kw in ("password", "secret", "token", "key")
            ):
                result["rejected_value"] = "[REDACTED]"
            else:
                result["rejected_value"] = self.rejected_value
        return result


class ValidationException(SentinelException):
    """Base class for all validation exceptions.

    Validation exceptions carry structured field-level error
    details suitable for API responses.
    """

    def __init__(
        self,
        message: str,
        *,
        errors: list[FieldError] | None = None,
        error_code: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._errors = list(errors) if errors else []
        super().__init__(
            message,
            error_code=error_code or "VAL-001",
            user_message=user_message or "The request contains invalid data.",
            severity=Severity.LOW,
            category=Category.VALIDATION,
            context=context,
            retryable=False,
            http_status=422,
            **kwargs,
        )

    @property
    def errors(self) -> list[FieldError]:
        """Return the field validation errors."""
        return list(self._errors)

    @property
    def error_count(self) -> int:
        """Return the number of validation errors."""
        return len(self._errors)

    def to_dict(self) -> dict[str, Any]:
        """Serialize with field errors."""
        result = super().to_dict()
        result["errors"] = [e.to_dict() for e in self._errors]
        return result


# ── Field-Level Exceptions ───────────────────────────────

class FieldRequiredError(ValidationException):
    """Raised when a required field is missing."""

    def __init__(
        self,
        field_name: str,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._field_name = field_name
        super().__init__(
            f"Required field '{field_name}' is missing",
            errors=[FieldError(field=field_name, message="This field is required.", code="required")],
            error_code="VAL-001",
            user_message=f"The field '{field_name}' is required.",
            context=context,
            **kwargs,
        )

    @property
    def field_name(self) -> str:
        return self._field_name


class FieldFormatError(ValidationException):
    """Raised when a field value does not match the expected format."""

    def __init__(
        self,
        field_name: str,
        expected_format: str,
        rejected_value: Any = None,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._field_name = field_name
        self._expected_format = expected_format
        super().__init__(
            f"Field '{field_name}' does not match format '{expected_format}'",
            errors=[
                FieldError(
                    field=field_name,
                    message=f"Must match format: {expected_format}",
                    code="invalid_format",
                    rejected_value=rejected_value,
                )
            ],
            error_code="VAL-002",
            user_message=f"The field '{field_name}' is not in the correct format.",
            context=context,
            **kwargs,
        )

    @property
    def expected_format(self) -> str:
        return self._expected_format


class FieldRangeError(ValidationException):
    """Raised when a field value is outside the allowed range."""

    def __init__(
        self,
        field_name: str,
        min_value: Any = None,
        max_value: Any = None,
        rejected_value: Any = None,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._field_name = field_name
        self._min_value = min_value
        self._max_value = max_value
        range_desc = ""
        if min_value is not None and max_value is not None:
            range_desc = f" between {min_value} and {max_value}"
        elif min_value is not None:
            range_desc = f" >= {min_value}"
        elif max_value is not None:
            range_desc = f" <= {max_value}"
        super().__init__(
            f"Field '{field_name}' is out of range{range_desc}",
            errors=[
                FieldError(
                    field=field_name,
                    message=f"Must be{range_desc}",
                    code="out_of_range",
                    rejected_value=rejected_value,
                )
            ],
            error_code="VAL-003",
            user_message=f"The field '{field_name}' has an invalid value.",
            context=context,
            **kwargs,
        )


class FieldLengthError(ValidationException):
    """Raised when a field value length is invalid."""

    def __init__(
        self,
        field_name: str,
        min_length: int | None = None,
        max_length: int | None = None,
        actual_length: int | None = None,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._field_name = field_name
        self._min_length = min_length
        self._max_length = max_length
        self._actual_length = actual_length

        if actual_length is not None and max_length is not None and actual_length > max_length:
            code = "too_long"
            desc = f" must not exceed {max_length} characters"
        elif actual_length is not None and min_length is not None and actual_length < min_length:
            code = "too_short"
            desc = f" must be at least {min_length} characters"
        else:
            code = "invalid_length"
            desc = " has an invalid length"

        super().__init__(
            f"Field '{field_name}'{desc}",
            errors=[
                FieldError(
                    field=field_name,
                    message=desc.strip(),
                    code=code,
                )
            ],
            error_code="VAL-004" if code == "too_long" else "VAL-005",
            user_message=f"The field '{field_name}' has an invalid length.",
            context=context,
            **kwargs,
        )


class FieldDuplicateError(ValidationException):
    """Raised when a duplicate value is detected."""

    def __init__(
        self,
        field_name: str,
        rejected_value: Any = None,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._field_name = field_name
        super().__init__(
            f"Duplicate value for field '{field_name}'",
            errors=[
                FieldError(
                    field=field_name,
                    message="This value already exists.",
                    code="duplicate",
                    rejected_value=rejected_value,
                )
            ],
            error_code="VAL-006",
            user_message=f"The value for '{field_name}' already exists.",
            context=context,
            http_status=409,
            **kwargs,
        )


class FieldEnumError(ValidationException):
    """Raised when a field value is not one of the allowed enum values."""

    def __init__(
        self,
        field_name: str,
        allowed_values: list[str],
        rejected_value: Any = None,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._field_name = field_name
        self._allowed_values = allowed_values
        super().__init__(
            f"Field '{field_name}' must be one of: {', '.join(allowed_values)}",
            errors=[
                FieldError(
                    field=field_name,
                    message=f"Must be one of: {', '.join(allowed_values)}",
                    code="invalid_enum",
                    rejected_value=rejected_value,
                )
            ],
            error_code="VAL-007",
            user_message=f"The field '{field_name}' has an invalid value.",
            context=context,
            **kwargs,
        )

    @property
    def allowed_values(self) -> list[str]:
        return list(self._allowed_values)


class FieldReferenceError(ValidationException):
    """Raised when a referenced resource does not exist."""

    def __init__(
        self,
        field_name: str,
        referenced_type: str,
        referenced_id: str,
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._field_name = field_name
        self._referenced_type = referenced_type
        self._referenced_id = referenced_id
        super().__init__(
            f"Referenced {referenced_type} '{referenced_id}' not found",
            errors=[
                FieldError(
                    field=field_name,
                    message=f"Referenced {referenced_type} does not exist.",
                    code="invalid_reference",
                )
            ],
            error_code="VAL-008",
            user_message=f"The referenced {referenced_type.lower()} was not found.",
            context=context,
            http_status=404,
            **kwargs,
        )

    @property
    def referenced_type(self) -> str:
        return self._referenced_type

    @property
    def referenced_id(self) -> str:
        return self._referenced_id


class CompoundValidationError(ValidationException):
    """Aggregates multiple validation errors into a single exception.

    Useful for collecting all validation errors before raising.
    """

    def __init__(
        self,
        errors: list[FieldError],
        *,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        count = len(errors)
        super().__init__(
            f"Validation failed with {count} error(s)",
            errors=errors,
            error_code="VAL-000",
            user_message=f"The request contains {count} validation error(s).",
            context=context,
            **kwargs,
        )

    def add_error(self, error: FieldError) -> None:
        """Add a field error to the collection.

        Note: This mutates the internal list but the dataclass
        is frozen at the Pydantic level.
        """
        self._errors.append(error)
