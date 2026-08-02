"""Manifest for Sentinel SIEM.

Plugin manifest handling.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import structlog

from app.scanners.core.metadata import ScannerManifest

logger = structlog.get_logger()


class ManifestError(Exception):
    """Manifest error."""
    pass


class ManifestLoader:
    """Manifest loader.

    Loads and parses scanner manifests.

    Example:
        loader = ManifestLoader()
        manifest = loader.load_from_file("scanner.json")
    """

    REQUIRED_FIELDS = ["scanner_id", "name", "version"]

    def load_from_file(self, file_path: str | Path) -> ScannerManifest:
        """Load manifest from file.

        Args:
            file_path: Manifest file path.

        Returns:
            Parsed manifest.

        Raises:
            ManifestError: If load fails.
        """
        file_path = Path(file_path)
        if not file_path.exists():
            raise ManifestError(f"Manifest file not found: {file_path}")

        try:
            with open(file_path, "r") as f:
                data = json.load(f)
        except json.JSONDecodeError as e:
            raise ManifestError(f"Invalid JSON in manifest: {e}") from e
        except Exception as e:
            raise ManifestError(f"Failed to read manifest: {e}") from e

        return self.parse_manifest(data)

    def load_from_dict(self, data: dict[str, Any]) -> ScannerManifest:
        """Load manifest from dictionary.

        Args:
            data: Manifest data.

        Returns:
            Parsed manifest.

        Raises:
            ManifestError: If parse fails.
        """
        return self.parse_manifest(data)

    def parse_manifest(self, data: dict[str, Any]) -> ScannerManifest:
        """Parse manifest data.

        Args:
            data: Manifest data.

        Returns:
            Parsed manifest.

        Raises:
            ManifestError: If validation fails.
        """
        # Validate required fields
        for field in self.REQUIRED_FIELDS:
            if field not in data:
                raise ManifestError(f"Missing required field: {field}")

        try:
            manifest = ScannerManifest(**data)
        except Exception as e:
            raise ManifestError(f"Invalid manifest data: {e}") from e

        return manifest

    def save_to_file(
        self,
        manifest: ScannerManifest,
        file_path: str | Path,
    ) -> None:
        """Save manifest to file.

        Args:
            manifest: Manifest to save.
            file_path: Output file path.
        """
        file_path = Path(file_path)
        data = manifest.to_dict()

        with open(file_path, "w") as f:
            json.dump(data, f, indent=2, default=str)

        logger.info(
            "manifest_saved",
            scanner_id=manifest.scanner_id,
            path=str(file_path),
        )


class ManifestValidator:
    """Manifest validator.

    Validates scanner manifests.

    Example:
        validator = ManifestValidator()
        result = validator.validate(manifest)
    """

    VALID_TARGET_TYPES = {
        "single_host", "multiple_hosts", "cidr", "domain",
        "subdomain", "url", "cloud_account", "kubernetes", "container",
    }

    def validate(self, manifest: ScannerManifest) -> list[str]:
        """Validate manifest.

        Args:
            manifest: Manifest to validate.

        Returns:
            List of validation errors.
        """
        errors = []

        # Validate scanner_id format
        if not manifest.scanner_id.isalnum() and "-" not in manifest.scanner_id:
            errors.append("Scanner ID must be alphanumeric or contain hyphens")

        # Validate version format (simple semver check)
        version_parts = manifest.version.split(".")
        if len(version_parts) < 3:
            errors.append("Version must follow semantic versioning (x.y.z)")
        else:
            for part in version_parts:
                if not part.isdigit():
                    errors.append(f"Invalid version part: {part}")
                    break

        # Validate target types
        for target_type in manifest.supported_target_types:
            if target_type not in self.VALID_TARGET_TYPES:
                errors.append(f"Unknown target type: {target_type}")

        # Validate resource requirements
        if manifest.resource_requirements.min_memory_mb <= 0:
            errors.append("Minimum memory must be positive")
        if manifest.resource_requirements.min_cpu_cores <= 0:
            errors.append("Minimum CPU cores must be positive")
        if manifest.resource_requirements.max_memory_mb < manifest.resource_requirements.min_memory_mb:
            errors.append("Maximum memory must be >= minimum memory")

        return errors
