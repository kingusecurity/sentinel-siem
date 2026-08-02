"""Profile Validator for Sentinel SIEM.

Assessment profile validation.
"""

from __future__ import annotations

from typing import Any

from app.assessment.validation.validator import BaseValidator, ValidationResult
from app.assessment.models.profile import ProfileType, ScannerType


class ProfileValidator(BaseValidator):
    """Profile validator.

    Validates assessment profiles.

    Example:
        validator = ProfileValidator()
        result = await validator.validate(profile_data)
    """

    VALID_SCANNER_TYPES = {s.value for s in ScannerType}

    async def validate(self, data: dict[str, Any]) -> ValidationResult:
        """Validate profile data.

        Args:
            data: Profile data.

        Returns:
            Validation result.
        """
        result = ValidationResult()

        # Validate name
        if not data.get("name"):
            result.add_error("Profile name is required")
        elif len(data["name"]) > 255:
            result.add_error("Profile name must be 255 characters or less")

        # Validate profile type
        if data.get("profile_type"):
            try:
                ProfileType(data["profile_type"])
            except ValueError:
                result.add_error(
                    f"Invalid profile type: {data['profile_type']}. "
                    f"Valid types: {[t.value for t in ProfileType]}"
                )

        # Validate scanners
        scanners = data.get("scanners", [])
        if not scanners:
            result.add_warning("Profile has no scanners defined")
        else:
            scanner_validation = await self._validate_scanners(scanners)
            if not scanner_validation.is_valid:
                result.errors.extend(scanner_validation.errors)
                result.is_valid = False
            result.warnings.extend(scanner_validation.warnings)

        # Validate config
        if data.get("config"):
            config_validation = await self._validate_config(data["config"])
            if not config_validation.is_valid:
                result.errors.extend(config_validation.errors)
                result.is_valid = False

        return result

    async def _validate_scanners(self, scanners: list[dict[str, Any]]) -> ValidationResult:
        """Validate scanner configurations.

        Args:
            scanners: Scanner configurations.

        Returns:
            Validation result.
        """
        result = ValidationResult()

        for i, scanner in enumerate(scanners):
            # Validate scanner type
            scanner_type = scanner.get("type")
            if not scanner_type:
                result.add_error(f"Scanner {i}: type is required")
            elif scanner_type not in self.VALID_SCANNER_TYPES:
                result.add_error(
                    f"Scanner {i}: invalid type '{scanner_type}'. "
                    f"Valid types: {sorted(self.VALID_SCANNER_TYPES)}"
                )

            # Validate scanner config if present
            config = scanner.get("config", {})
            if config:
                config_validation = await self._validate_scanner_config(scanner_type, config)
                if not config_validation.is_valid:
                    result.errors.extend(config_validation.errors)
                    result.is_valid = False

        return result

    async def _validate_scanner_config(
        self,
        scanner_type: str,
        config: dict[str, Any],
    ) -> ValidationResult:
        """Validate scanner-specific configuration.

        Args:
            scanner_type: Scanner type.
            config: Scanner configuration.

        Returns:
            Validation result.
        """
        result = ValidationResult()

        # Common validations
        if "timeout" in config:
            timeout = config["timeout"]
            if not isinstance(timeout, (int, float)) or timeout <= 0:
                result.add_error("Timeout must be a positive number")

        if "max_threads" in config:
            max_threads = config["max_threads"]
            if not isinstance(max_threads, int) or max_threads <= 0:
                result.add_error("Max threads must be a positive integer")

        # Scanner-specific validations
        if scanner_type == "port_scanner":
            if "ports" in config:
                ports = config["ports"]
                if isinstance(ports, str):
                    if not self._is_valid_port_range(ports):
                        result.add_error(f"Invalid port range: {ports}")

        elif scanner_type == "web_scanner":
            if "max_depth" in config:
                max_depth = config["max_depth"]
                if not isinstance(max_depth, int) or max_depth < 1:
                    result.add_error("Max depth must be a positive integer")

        return result

    async def _validate_config(self, config: dict[str, Any]) -> ValidationResult:
        """Validate profile configuration.

        Args:
            config: Configuration.

        Returns:
            Validation result.
        """
        result = ValidationResult()

        # Validate custom settings
        if "settings" in config:
            settings = config["settings"]
            if not isinstance(settings, dict):
                result.add_error("Settings must be a dictionary")

        return result
