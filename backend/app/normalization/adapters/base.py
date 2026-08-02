"""Base Adapter for Sentinel SIEM.

Base adapter interface for scanner normalization.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from app.normalization.canonical.finding import CanonicalFinding


class BaseAdapter(ABC):
    """Base adapter interface.

    All scanner adapters must implement this interface.

    Example:
        class NmapAdapter(BaseAdapter):
            @property
            def scanner_id(self) -> str:
                return "nmap"

            async def normalize(self, raw_output: dict[str, Any]) -> list[CanonicalFinding]:
                # Normalize Nmap output
                pass
    """

    @property
    @abstractmethod
    def scanner_id(self) -> str:
        """Get scanner identifier."""
        ...

    @property
    @abstractmethod
    def scanner_name(self) -> str:
        """Get scanner display name."""
        ...

    @property
    def supported_output_formats(self) -> list[str]:
        """Get supported output formats.

        Returns:
            List of supported formats.
        """
        return ["json"]

    @abstractmethod
    async def normalize(
        self,
        raw_output: dict[str, Any],
        context: dict[str, Any] | None = None,
    ) -> list[CanonicalFinding]:
        """Normalize raw scanner output.

        Args:
            raw_output: Raw scanner output.
            context: Additional context.

        Returns:
            List of normalized findings.
        """
        ...

    async def validate_output(self, raw_output: dict[str, Any]) -> bool:
        """Validate raw scanner output.

        Args:
            raw_output: Raw output to validate.

        Returns:
            True if valid.
        """
        return bool(raw_output)

    def get_field_mapping(self) -> dict[str, str]:
        """Get field mapping.

        Returns:
            Mapping of raw fields to canonical fields.
        """
        return {}

    def get_severity_mapping(self) -> dict[str, str]:
        """Get severity mapping.

        Returns:
            Mapping of raw severities to canonical severities.
        """
        return {}

    def supports_output(self, raw_output: dict[str, Any]) -> bool:
        """Check if adapter supports output format.

        Args:
            raw_output: Raw output.

        Returns:
            True if supported.
        """
        # Default: check for expected keys
        return True
