"""Dispatcher for Sentinel SIEM.

Normalization dispatch management.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.normalization.adapters.base import BaseAdapter
from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.engine.registry import AdapterRegistry

logger = structlog.get_logger()


class NormalizationDispatcher:
    """Normalization dispatcher.

    Dispatches normalization to appropriate adapter.

    Example:
        dispatcher = NormalizationDispatcher(registry)
        findings = await dispatcher.dispatch("nmap", raw_output)
    """

    def __init__(self, registry: AdapterRegistry | None = None) -> None:
        """Initialize dispatcher.

        Args:
            registry: Adapter registry.
        """
        self._registry = registry or AdapterRegistry()

    async def dispatch(
        self,
        scanner_id: str,
        raw_output: dict[str, Any],
        context: dict[str, Any] | None = None,
    ) -> list[CanonicalFinding]:
        """Dispatch normalization.

        Args:
            scanner_id: Scanner ID.
            raw_output: Raw output.
            context: Additional context.

        Returns:
            List of normalized findings.

        Raises:
            ValueError: If adapter not found.
        """
        adapter = self._registry.get(scanner_id)
        if not adapter:
            raise ValueError(f"Adapter not found: {scanner_id}")

        try:
            findings = await adapter.normalize(raw_output, context)

            logger.info(
                "normalization_completed",
                scanner_id=scanner_id,
                findings_count=len(findings),
            )

            return findings

        except Exception as e:
            logger.error(
                "normalization_failed",
                scanner_id=scanner_id,
                error=str(e),
            )
            raise

    async def dispatch_auto(
        self,
        raw_output: dict[str, Any],
        context: dict[str, Any] | None = None,
    ) -> list[CanonicalFinding]:
        """Dispatch with auto-detected adapter.

        Args:
            raw_output: Raw output.
            context: Additional context.

        Returns:
            List of normalized findings.

        Raises:
            ValueError: If no adapter supports output.
        """
        adapter = self._registry.find_adapter_for_output(raw_output)
        if not adapter:
            raise ValueError("No adapter found for output format")

        return await self.dispatch(adapter.scanner_id, raw_output, context)

    def get_supported_scanners(self) -> list[str]:
        """Get list of supported scanner IDs.

        Returns:
            List of scanner IDs.
        """
        return [a.scanner_id for a in self._registry.list_adapters()]
