"""Validator for Sentinel SIEM.

Base validation utilities.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ValidationResult:
    """Validation result."""

    is_valid: bool = True
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def add_error(self, error: str) -> None:
        """Add validation error.

        Args:
            error: Error message.
        """
        self.errors.append(error)
        self.is_valid = False

    def add_warning(self, warning: str) -> None:
        """Add validation warning.

        Args:
            warning: Warning message.
        """
        self.warnings.append(warning)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "is_valid": self.is_valid,
            "errors": self.errors,
            "warnings": self.warnings,
            "metadata": self.metadata,
        }


class BaseValidator:
    """Base validator class.

    All validators should extend this class.

    Example:
        class MyValidator(BaseValidator):
            async def validate(self, data: Any) -> ValidationResult:
                result = ValidationResult()
                # validation logic
                return result
    """

    async def validate(self, data: Any) -> ValidationResult:
        """Validate data.

        Args:
            data: Data to validate.

        Returns:
            Validation result.
        """
        raise NotImplementedError

    def _is_valid_ip(self, value: str) -> bool:
        """Check if value is valid IP address.

        Args:
            value: Value to check.

        Returns:
            True if valid IP.
        """
        parts = value.split(".")
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(part) <= 255 for part in parts)
        except ValueError:
            return False

    def _is_valid_cidr(self, value: str) -> bool:
        """Check if value is valid CIDR notation.

        Args:
            value: Value to check.

        Returns:
            True if valid CIDR.
        """
        if "/" not in value:
            return False
        parts = value.split("/")
        if len(parts) != 2:
            return False
        ip, prefix = parts
        if not self._is_valid_ip(ip):
            return False
        try:
            prefix_int = int(prefix)
            return 0 <= prefix_int <= 32
        except ValueError:
            return False

    def _is_valid_hostname(self, value: str) -> bool:
        """Check if value is valid hostname.

        Args:
            value: Value to check.

        Returns:
            True if valid hostname.
        """
        if not value or len(value) > 255:
            return False
        labels = value.split(".")
        for label in labels:
            if not label or len(label) > 63:
                return False
            if not label.isalnum() and "-" not in label:
                return False
            if label.startswith("-") or label.endswith("-"):
                return False
        return True

    def _is_valid_url(self, value: str) -> bool:
        """Check if value is valid URL.

        Args:
            value: Value to check.

        Returns:
            True if valid URL.
        """
        return value.startswith(("http://", "https://"))

    def _is_valid_port_range(self, value: str) -> bool:
        """Check if value is valid port range.

        Args:
            value: Value to check.

        Returns:
            True if valid port range.
        """
        if not value:
            return True
        try:
            if "-" in value:
                start, end = value.split("-")
                start_int, end_int = int(start), int(end)
                return 1 <= start_int <= 65535 and 1 <= end_int <= 65535
            else:
                port = int(value)
                return 1 <= port <= 65535
        except ValueError:
            return False
