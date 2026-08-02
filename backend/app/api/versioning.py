"""API Versioning for Sentinel SIEM.

API version routing and management.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from app.api.constants import API_V1_PREFIX


class APIVersionManager:
    """API version manager.

    Manages API version routing and provides extensibility for future versions.

    Example:
        manager = APIVersionManager()
        manager.register_v1(v1_router)
        app.include_router(manager.get_router())
    """

    def __init__(self) -> None:
        """Initialize the version manager."""
        self._versions: dict[str, APIRouter] = {}
        self._current_version = "v1"

    def register_version(
        self,
        version: str,
        router: APIRouter,
        prefix: str | None = None,
    ) -> None:
        """Register an API version.

        Args:
            version: Version string (e.g., "v1", "v2").
            router: APIRouter for this version.
            prefix: Optional prefix override.
        """
        version_prefix = prefix or f"/api/{version}"
        self._versions[version] = {
            "router": router,
            "prefix": version_prefix,
        }

    def get_router(self) -> APIRouter:
        """Get the main versioned router.

        Returns:
            APIRouter with all versions registered.
        """
        main_router = APIRouter()

        for version, config in self._versions.items():
            router = config["router"]
            prefix = config["prefix"]
            main_router.include_router(router, prefix=prefix)

        return main_router

    def get_version_prefix(self, version: str) -> str:
        """Get the prefix for a version.

        Args:
            version: Version string.

        Returns:
            Version prefix.
        """
        config = self._versions.get(version)
        if config is None:
            raise ValueError(f"Version {version} not registered")
        return config["prefix"]

    def get_available_versions(self) -> list[str]:
        """Get list of available versions.

        Returns:
            List of version strings.
        """
        return list(self._versions.keys())

    def get_current_version(self) -> str:
        """Get the current version.

        Returns:
            Current version string.
        """
        return self._current_version

    def set_current_version(self, version: str) -> None:
        """Set the current version.

        Args:
            version: Version string.
        """
        if version not in self._versions:
            raise ValueError(f"Version {version} not registered")
        self._current_version = version


def create_version_manager() -> APIVersionManager:
    """Create an API version manager.

    Returns:
        Configured version manager.
    """
    return APIVersionManager()
