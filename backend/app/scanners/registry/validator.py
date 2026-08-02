"""Validator for Sentinel SIEM.

Scanner validation utilities.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.scanners.core.scanner import BaseScanner
from app.scanners.core.metadata import ScannerManifest


@dataclass
class ValidationResult:
    """Validation result."""

    is_valid: bool = True
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def add_error(self, error: str) -> None:
        """Add error.

        Args:
            error: Error message.
        """
        self.errors.append(error)
        self.is_valid = False

    def add_warning(self, warning: str) -> None:
        """Add warning.

        Args:
            warning: Warning message.
        """
        self.warnings.append(warning)


class ScannerValidator:
    """Scanner validator.

    Validates scanner implementations.

    Example:
        validator = ScannerValidator()
        result = validator.validate_scanner(nmap_scanner)
    """

    REQUIRED_METHODS = ["metadata", "initialize", "execute", "cleanup", "health_check"]

    def validate_scanner(self, scanner: BaseScanner) -> ValidationResult:
        """Validate scanner implementation.

        Args:
            scanner: Scanner to validate.

        Returns:
            Validation result.
        """
        result = ValidationResult()

        # Check metadata
        try:
            metadata = scanner.metadata
            if not metadata.scanner_id:
                result.add_error("Scanner ID is required")
            if not metadata.name:
                result.add_error("Scanner name is required")
            if not metadata.version:
                result.add_error("Scanner version is required")
        except Exception as e:
            result.add_error(f"Failed to get metadata: {e}")

        # Check required methods
        for method_name in self.REQUIRED_METHODS:
            if not hasattr(scanner, method_name):
                result.add_error(f"Missing required method: {method_name}")
            elif not callable(getattr(scanner, method_name)):
                result.add_error(f"Method not callable: {method_name}")

        # Validate target types
        if hasattr(scanner, 'metadata') and scanner.metadata.supported_target_types:
            for target_type in scanner.metadata.supported_target_types:
                if not target_type:
                    result.add_warning("Empty target type found")

        return result

    def validate_manifest(
        self,
        manifest: ScannerManifest,
        platform_version: str = "0.5.0",
    ) -> ValidationResult:
        """Validate scanner manifest.

        Args:
            manifest: Manifest to validate.
            platform_version: Platform version.

        Returns:
            Validation result.
        """
        result = ValidationResult()

        # Required fields
        if not manifest.scanner_id:
            result.add_error("Scanner ID is required")
        if not manifest.name:
            result.add_error("Scanner name is required")
        if not manifest.version:
            result.add_error("Scanner version is required")

        # Platform compatibility
        if not manifest.is_compatible_with_platform(platform_version):
            result.add_error(
                f"Incompatible with platform version {platform_version} "
                f"(requires >= {manifest.min_platform_version})"
            )

        # Validate target types
        valid_target_types = {
            "single_host", "multiple_hosts", "cidr", "domain",
            "subdomain", "url", "cloud_account", "kubernetes", "container",
        }
        for target_type in manifest.supported_target_types:
            if target_type not in valid_target_types:
                result.add_warning(f"Unknown target type: {target_type}")

        # Validate resource requirements
        if manifest.resource_requirements.min_memory_mb <= 0:
            result.add_error("Minimum memory must be positive")
        if manifest.resource_requirements.min_cpu_cores <= 0:
            result.add_error("Minimum CPU cores must be positive")

        return result

    def validate_config(
        self,
        scanner: BaseScanner,
        config: dict[str, Any],
    ) -> ValidationResult:
        """Validate scanner configuration.

        Args:
            scanner: Scanner.
            config: Configuration to validate.

        Returns:
            Validation result.
        """
        result = ValidationResult()

        # Check required config
        required = scanner.metadata.required_config
        for key in required:
            if key not in config:
                result.add_error(f"Missing required config: {key}")

        # Check unknown config keys
        known_keys = set(required + scanner.metadata.optional_config)
        for key in config:
            if key not in known_keys:
                result.add_warning(f"Unknown config key: {key}")

        return result
