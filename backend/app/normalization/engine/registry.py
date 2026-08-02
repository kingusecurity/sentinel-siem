"""Registry for Sentinel SIEM.

Adapter registry management.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.normalization.adapters.base import BaseAdapter

logger = structlog.get_logger()


class AdapterRegistry:
    """Adapter registry.

    Central registry for normalization adapters.

    Example:
        registry = AdapterRegistry()
        registry.register(NmapAdapter())
        adapter = registry.get("nmap")
    """

    def __init__(self) -> None:
        """Initialize registry."""
        self._adapters: dict[str, BaseAdapter] = {}

    def register(self, adapter: BaseAdapter) -> None:
        """Register adapter.

        Args:
            adapter: Adapter to register.

        Raises:
            ValueError: If adapter already registered.
        """
        scanner_id = adapter.scanner_id
        if scanner_id in self._adapters:
            raise ValueError(f"Adapter already registered: {scanner_id}")

        self._adapters[scanner_id] = adapter

        logger.info(
            "adapter_registered",
            scanner_id=scanner_id,
            scanner_name=adapter.scanner_name,
        )

    def unregister(self, scanner_id: str) -> BaseAdapter:
        """Unregister adapter.

        Args:
            scanner_id: Scanner ID.

        Returns:
            Removed adapter.

        Raises:
            KeyError: If adapter not found.
        """
        adapter = self._adapters.pop(scanner_id)

        logger.info(
            "adapter_unregistered",
            scanner_id=scanner_id,
        )

        return adapter

    def get(self, scanner_id: str) -> BaseAdapter | None:
        """Get adapter by scanner ID.

        Args:
            scanner_id: Scanner ID.

        Returns:
            Adapter or None.
        """
        return self._adapters.get(scanner_id)

    def has(self, scanner_id: str) -> bool:
        """Check if adapter is registered.

        Args:
            scanner_id: Scanner ID.

        Returns:
            True if registered.
        """
        return scanner_id in self._adapters

    def list_adapters(self) -> list[BaseAdapter]:
        """List all registered adapters.

        Returns:
            List of adapters.
        """
        return list(self._adapters.values())

    def find_adapter_for_output(
        self,
        raw_output: dict[str, Any],
    ) -> BaseAdapter | None:
        """Find adapter that supports output format.

        Args:
            raw_output: Raw output.

        Returns:
            Adapter or None.
        """
        for adapter in self._adapters.values():
            if adapter.supports_output(raw_output):
                return adapter
        return None

    def clear(self) -> None:
        """Clear all registered adapters."""
        self._adapters.clear()
        logger.info("registry_cleared")


# Global registry instance
_default_registry: AdapterRegistry | None = None


def get_registry() -> AdapterRegistry:
    """Get default adapter registry.

    Returns:
        Default registry.
    """
    global _default_registry
    if _default_registry is None:
        _default_registry = AdapterRegistry()
    return _default_registry
