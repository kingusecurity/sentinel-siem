"""Metadata Model for Sentinel SIEM.

Scanner metadata definitions.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


class ScannerVersion(BaseModel):
    """Scanner version information."""

    major: int = 0
    minor: int = 1
    patch: int = 0
    pre_release: str = ""
    build: str = ""

    @property
    def version_string(self) -> str:
        """Get version string."""
        version = f"{self.major}.{self.minor}.{self.patch}"
        if self.pre_release:
            version += f"-{self.pre_release}"
        if self.build:
            version += f"+{self.build}"
        return version

    def is_compatible(self, required: str) -> bool:
        """Check version compatibility.

        Args:
            required: Required version string.

        Returns:
            True if compatible.
        """
        # Simple semver comparison
        try:
            required_parts = required.split(".")
            required_major = int(required_parts[0])
            required_minor = int(required_parts[1]) if len(required_parts) > 1 else 0

            if self.major > required_major:
                return True
            if self.major == required_major and self.minor >= required_minor:
                return True
            return False
        except (ValueError, IndexError):
            return True  # If can't parse, assume compatible


class ScannerResourceRequirements(BaseModel):
    """Scanner resource requirements."""

    min_memory_mb: int = 256
    min_cpu_cores: int = 1
    max_memory_mb: int = 4096
    max_cpu_cores: int = 8
    disk_space_mb: int = 100
    network_access: bool = True
    privileges_required: str = "none"  # none, user, root, admin
    external_dependencies: list[str] = Field(default_factory=list)


class ScannerManifest(BaseModel):
    """Scanner manifest file."""

    scanner_id: str
    name: str
    version: str
    description: str = ""
    author: str = ""
    license: str = ""
    homepage: str = ""
    repository: str = ""
    min_platform_version: str = "0.5.0"
    max_platform_version: str = ""
    supported_target_types: list[str] = Field(default_factory=list)
    required_config: list[str] = Field(default_factory=list)
    optional_config: list[str] = Field(default_factory=list)
    capabilities: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    resource_requirements: ScannerResourceRequirements = Field(
        default_factory=ScannerResourceRequirements
    )
    entry_point: str = ""
    dependencies: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: dict[str, Any] = Field(default_factory=dict)

    def is_compatible_with_platform(self, platform_version: str) -> bool:
        """Check platform compatibility.

        Args:
            platform_version: Platform version.

        Returns:
            True if compatible.
        """
        # Check min version
        try:
            min_parts = self.min_platform_version.split(".")
            platform_parts = platform_version.split(".")

            min_major = int(min_parts[0])
            min_minor = int(min_parts[1]) if len(min_parts) > 1 else 0

            plat_major = int(platform_parts[0])
            plat_minor = int(platform_parts[1]) if len(platform_parts) > 1 else 0

            if plat_major < min_major:
                return False
            if plat_major == min_major and plat_minor < min_minor:
                return False
        except (ValueError, IndexError):
            pass

        # Check max version if set
        if self.max_platform_version:
            try:
                max_parts = self.max_platform_version.split(".")
                platform_parts = platform_version.split(".")

                max_major = int(max_parts[0])
                max_minor = int(max_parts[1]) if len(max_parts) > 1 else 999

                plat_major = int(platform_parts[0])
                plat_minor = int(platform_parts[1]) if len(platform_parts) > 1 else 0

                if plat_major > max_major:
                    return False
                if plat_major == max_major and plat_minor > max_minor:
                    return False
            except (ValueError, IndexError):
                pass

        return True

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "scanner_id": self.scanner_id,
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "author": self.author,
            "license": self.license,
            "homepage": self.homepage,
            "repository": self.repository,
            "min_platform_version": self.min_platform_version,
            "max_platform_version": self.max_platform_version,
            "supported_target_types": self.supported_target_types,
            "required_config": self.required_config,
            "optional_config": self.optional_config,
            "capabilities": self.capabilities,
            "tags": self.tags,
            "resource_requirements": self.resource_requirements.model_dump(),
            "entry_point": self.entry_point,
            "dependencies": self.dependencies,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "metadata": self.metadata,
        }
