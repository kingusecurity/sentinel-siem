"""Plugin Manager for Sentinel SIEM.

Scanner plugin management.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

import structlog

from app.scanners.core.scanner import BaseScanner
from app.scanners.core.metadata import ScannerManifest
from app.scanners.registry.registry import ScannerRegistry

logger = structlog.get_logger()


class PluginInfo:
    """Plugin information."""

    def __init__(
        self,
        scanner: BaseScanner,
        manifest: ScannerManifest,
        installed_at: datetime | None = None,
        installed_by: str | None = None,
    ) -> None:
        """Initialize plugin info.

        Args:
            scanner: Scanner instance.
            manifest: Scanner manifest.
            installed_at: Installation time.
            installed_by: Installed by user.
        """
        self.scanner = scanner
        self.manifest = manifest
        self.installed_at = installed_at or datetime.now(timezone.utc)
        self.installed_by = installed_by
        self.is_enabled = True

    @property
    def scanner_id(self) -> str:
        """Get scanner ID."""
        return self.manifest.scanner_id

    @property
    def name(self) -> str:
        """Get plugin name."""
        return self.manifest.name

    @property
    def version(self) -> str:
        """Get plugin version."""
        return self.manifest.version

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "scanner_id": self.scanner_id,
            "name": self.name,
            "version": self.version,
            "installed_at": self.installed_at.isoformat(),
            "installed_by": self.installed_by,
            "is_enabled": self.is_enabled,
            "manifest": self.manifest.to_dict(),
        }


class PluginManager:
    """Plugin manager.

    Manages scanner plugins.

    Example:
        manager = PluginManager(registry)
        await manager.install_plugin(scanner, manifest)
        await manager.uninstall_plugin("nmap")
    """

    def __init__(self, registry: ScannerRegistry) -> None:
        """Initialize manager.

        Args:
            registry: Scanner registry.
        """
        self._registry = registry
        self._plugins: dict[str, PluginInfo] = {}

    async def install_plugin(
        self,
        scanner: BaseScanner,
        manifest: ScannerManifest,
        installed_by: str | None = None,
    ) -> PluginInfo:
        """Install scanner plugin.

        Args:
            scanner: Scanner instance.
            manifest: Scanner manifest.
            installed_by: Installed by user.

        Returns:
            Plugin information.

        Raises:
            ValueError: If plugin already installed.
        """
        scanner_id = manifest.scanner_id

        if scanner_id in self._plugins:
            raise ValueError(f"Plugin already installed: {scanner_id}")

        # Validate manifest compatibility
        if not manifest.is_compatible_with_platform("0.5.0"):
            raise ValueError(
                f"Plugin incompatible with platform (requires >= {manifest.min_platform_version})"
            )

        # Initialize scanner
        await scanner.initialize({})

        # Register with registry
        self._registry.register(scanner)

        # Create plugin info
        plugin_info = PluginInfo(
            scanner=scanner,
            manifest=manifest,
            installed_by=installed_by,
        )
        self._plugins[scanner_id] = plugin_info

        logger.info(
            "plugin_installed",
            scanner_id=scanner_id,
            name=manifest.name,
            version=manifest.version,
            installed_by=installed_by,
        )

        return plugin_info

    async def uninstall_plugin(self, scanner_id: str) -> bool:
        """Uninstall scanner plugin.

        Args:
            scanner_id: Scanner ID.

        Returns:
            True if uninstalled.

        Raises:
            KeyError: If plugin not found.
        """
        if scanner_id not in self._plugins:
            raise KeyError(f"Plugin not found: {scanner_id}")

        plugin_info = self._plugins[scanner_id]

        # Cleanup scanner
        try:
            await plugin_info.scanner.cleanup()
        except Exception as e:
            logger.warning(
                "scanner_cleanup_error",
                scanner_id=scanner_id,
                error=str(e),
            )

        # Unregister from registry
        self._registry.unregister(scanner_id)

        # Remove plugin info
        del self._plugins[scanner_id]

        logger.info(
            "plugin_uninstalled",
            scanner_id=scanner_id,
        )

        return True

    def get_plugin(self, scanner_id: str) -> PluginInfo | None:
        """Get plugin info.

        Args:
            scanner_id: Scanner ID.

        Returns:
            Plugin info or None.
        """
        return self._plugins.get(scanner_id)

    def list_plugins(self) -> list[PluginInfo]:
        """List all installed plugins.

        Returns:
            List of plugin info.
        """
        return list(self._plugins.values())

    def list_enabled_plugins(self) -> list[PluginInfo]:
        """List enabled plugins.

        Returns:
            List of enabled plugin info.
        """
        return [p for p in self._plugins.values() if p.is_enabled]

    def enable_plugin(self, scanner_id: str) -> bool:
        """Enable plugin.

        Args:
            scanner_id: Scanner ID.

        Returns:
            True if enabled.
        """
        plugin = self._plugins.get(scanner_id)
        if not plugin:
            return False

        plugin.is_enabled = True
        logger.info("plugin_enabled", scanner_id=scanner_id)
        return True

    def disable_plugin(self, scanner_id: str) -> bool:
        """Disable plugin.

        Args:
            scanner_id: Scanner ID.

        Returns:
            True if disabled.
        """
        plugin = self._plugins.get(scanner_id)
        if not plugin:
            return False

        plugin.is_enabled = False
        logger.info("plugin_disabled", scanner_id=scanner_id)
        return True

    def has_plugin(self, scanner_id: str) -> bool:
        """Check if plugin is installed.

        Args:
            scanner_id: Scanner ID.

        Returns:
            True if installed.
        """
        return scanner_id in self._plugins

    def get_scanner(self, scanner_id: str) -> BaseScanner | None:
        """Get scanner instance.

        Args:
            scanner_id: Scanner ID.

        Returns:
            Scanner or None.
        """
        plugin = self._plugins.get(scanner_id)
        return plugin.scanner if plugin else None
