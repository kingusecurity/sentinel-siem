"""Target Validator for Sentinel SIEM.

Assessment target validation.
"""

from __future__ import annotations

import re
from typing import Any

from app.assessment.validation.validator import BaseValidator, ValidationResult
from app.assessment.models.target import TargetType


class TargetValidator(BaseValidator):
    """Target validator.

    Validates assessment targets.

    Example:
        validator = TargetValidator()
        result = await validator.validate(target_data)
    """

    async def validate(self, data: dict[str, Any]) -> ValidationResult:
        """Validate target data.

        Args:
            data: Target data.

        Returns:
            Validation result.
        """
        result = ValidationResult()

        # Validate name
        if not data.get("name"):
            result.add_error("Target name is required")
        elif len(data["name"]) > 255:
            result.add_error("Target name must be 255 characters or less")

        # Validate target type
        target_type = data.get("target_type")
        if not target_type:
            result.add_error("Target type is required")
        else:
            try:
                TargetType(target_type)
            except ValueError:
                result.add_error(
                    f"Invalid target type: {target_type}. "
                    f"Valid types: {[t.value for t in TargetType]}"
                )

        # Validate address based on type
        address = data.get("address")
        if not address:
            result.add_error("Target address is required")
        elif target_type:
            address_validation = await self._validate_address(address, TargetType(target_type))
            if not address_validation.is_valid:
                result.errors.extend(address_validation.errors)
                result.is_valid = False
            result.warnings.extend(address_validation.warnings)

        # Validate port range
        if data.get("port_range"):
            if not self._is_valid_port_range(data["port_range"]):
                result.add_error(f"Invalid port range: {data['port_range']}")

        # Validate priority
        if "priority" in data:
            priority = data["priority"]
            if not isinstance(priority, int) or priority < 0:
                result.add_error("Priority must be a non-negative integer")

        return result

    async def _validate_address(
        self,
        address: str,
        target_type: TargetType,
    ) -> ValidationResult:
        """Validate address based on target type.

        Args:
            address: Address to validate.
            target_type: Target type.

        Returns:
            Validation result.
        """
        result = ValidationResult()

        if target_type == TargetType.SINGLE_HOST:
            if not (self._is_valid_ip(address) or self._is_valid_hostname(address)):
                result.add_error(
                    f"Invalid address for single host: {address}. "
                    "Must be a valid IP address or hostname."
                )

        elif target_type == TargetType.MULTIPLE_HOSTS:
            hosts = [h.strip() for h in address.split(",")]
            for host in hosts:
                if not (self._is_valid_ip(host) or self._is_valid_hostname(host)):
                    result.add_error(
                        f"Invalid host in list: {host}. "
                        "Must be a valid IP address or hostname."
                    )

        elif target_type == TargetType.CIDR:
            if not self._is_valid_cidr(address):
                result.add_error(
                    f"Invalid CIDR notation: {address}. "
                    "Must be a valid CIDR (e.g., 192.168.1.0/24)."
                )

        elif target_type == TargetType.DOMAIN:
            if not self._is_valid_hostname(address):
                result.add_error(
                    f"Invalid domain: {address}. "
                    "Must be a valid hostname."
                )

        elif target_type == TargetType.SUBDOMAIN:
            if not self._is_valid_hostname(address):
                result.add_error(
                    f"Invalid subdomain: {address}. "
                    "Must be a valid hostname."
                )

        elif target_type == TargetType.URL:
            if not self._is_valid_url(address):
                result.add_error(
                    f"Invalid URL: {address}. "
                    "Must start with http:// or https://."
                )

        elif target_type == TargetType.CLOUD_ACCOUNT:
            # Cloud account validation is more flexible
            if not address or len(address) < 3:
                result.add_error("Cloud account identifier must be at least 3 characters")

        elif target_type in {TargetType.KUBERNETES, TargetType.CONTAINER}:
            # These are future types, basic validation
            if not address or len(address) < 1:
                result.add_error("Address is required")

        return result

    async def validate_targets_batch(
        self,
        targets: list[dict[str, Any]],
    ) -> ValidationResult:
        """Validate multiple targets.

        Args:
            targets: List of target data.

        Returns:
            Validation result.
        """
        result = ValidationResult()

        if not targets:
            result.add_error("At least one target is required")
            return result

        # Check for duplicate names
        names = [t.get("name") for t in targets if t.get("name")]
        if len(names) != len(set(names)):
            result.add_warning("Duplicate target names detected")

        # Validate each target
        for i, target in enumerate(targets):
            target_result = await self.validate(target)
            if not target_result.is_valid:
                for error in target_result.errors:
                    result.add_error(f"Target {i}: {error}")
            result.warnings.extend(target_result.warnings)

        return result
