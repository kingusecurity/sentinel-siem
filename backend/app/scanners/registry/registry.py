"""Registry for Sentinel SIEM.

Scanner registry management.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.scanners.core.scanner import BaseScanner, ScannerMetadata, ScannerStatus

logger = structlog.get_logger()


class ScannerRegistry:
    """Scanner registry.

    Central registry for scanner management.

    Example:
        registry = ScannerRegistry()
        registry.register(nmap_scanner)
        scanner = registry.get("nmap")
    """

    def __init__(self) -> None:
        """Initialize registry."""
        self._scanners: dict[str, BaseScanner] = {}
        self._metadata_cache: dict[str, ScannerMetadata] = {}

    def register(self, scanner: BaseScanner) -> None:
        """Register scanner.

        Args:
            scanner: Scanner to register.

        Raises:
            ValueError: If scanner already registered.
        """
        scanner_id = scanner.scanner_id
        if scanner_id in self._scanners:
            raise ValueError(f"Scanner already registered: {scanner_id}")

        self._scanners[scanner_id] = scanner
        self._metadata_cache[scanner_id] = scanner.metadata

        logger.info(
            "scanner_registered",
            scanner_id=scanner_id,
            name=scanner.name,
            version=scanner.version,
        )

    def unregister(self, scanner_id: str) -> BaseScanner:
        """Unregister scanner.

        Args:
            scanner_id: Scanner ID.

        Returns:
            Removed scanner.

        Raises:
            KeyError: If scanner not found.
        """
        scanner = self._scanners.pop(scanner_id)
        self._metadata_cache.pop(scanner_id, None)

        logger.info(
            "scanner_unregistered",
            scanner_id=scanner_id,
        )

        return scanner

    def get(self, scanner_id: str) -> BaseScanner | None:
        """Get scanner by ID.

        Args:
            scanner_id: Scanner ID.

        Returns:
            Scanner or None.
        """
        return self._scanners.get(scanner_id)

    def has(self, scanner_id: str) -> bool:
        """Check if scanner is registered.

        Args:
            scanner_id: Scanner ID.

        Returns:
            True if registered.
        """
        return scanner_id in self._scanners

    def list_scanners(self) -> list[BaseScanner]:
        """List all registered scanners.

        Returns:
            List of scanners.
        """
        return list(self._scanners.values())

    def list_metadata(self) -> list[ScannerMetadata]:
        """List all scanner metadata.

        Returns:
            List of metadata.
        """
        return list(self._metadata_cache.values())

    def get_by_capability(self, capability_type: str) -> list[BaseScanner]:
        """Get scanners by capability.

        Args:
            capability_type: Capability type.

        Returns:
            List of scanners with capability.
        """
        result = []
        for scanner in self._scanners.values():
            for cap in scanner.metadata.capabilities:
                if cap.name == capability_type:
                    result.append(scanner)
                    break
        return result

    def get_by_target_type(self, target_type: str) -> list[BaseScanner]:
        """Get scanners by target type.

        Args:
            target_type: Target type.

        Returns:
            List of scanners supporting target type.
        """
        result = []
        for scanner in self._scanners.values():
            if target_type in scanner.metadata.supported_target_types:
                result.append(scanner)
        return result

    def get_compatible(
        self,
        target_type: str | None = None,
        capabilities: list[str] | None = None,
    ) -> list[BaseScanner]:
        """Get compatible scanners.

        Args:
            target_type: Target type filter.
            capabilities: Required capabilities.

        Returns:
            List of compatible scanners.
        """
        result = []
        for scanner in self._scanners.values():
            if target_type and target_type not in scanner.metadata.supported_target_types:
                continue
            if capabilities:
                scanner_caps = [c.name for c in scanner.metadata.capabilities]
                if not all(c in scanner_caps for c in capabilities):
                    continue
            result.append(scanner)
        return result

    def clear(self) -> None:
        """Clear all registered scanners."""
        self._scanners.clear()
        self._metadata_cache.clear()

        logger.info("registry_cleared")


# Global registry instance
_default_registry: ScannerRegistry | None = None


def get_registry() -> ScannerRegistry:
    """Get default scanner registry.

    Returns:
        Default registry.
    """
    global _default_registry
    if _default_registry is None:
        _default_registry = ScannerRegistry()
    return _default_registry
