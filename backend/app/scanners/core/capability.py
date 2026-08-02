"""Capability Model for Sentinel SIEM.

Scanner capability definitions and negotiation.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class CapabilityType(str, Enum):
    """Capability types."""

    PORT_SCAN = "port_scan"
    VULNERABILITY_SCAN = "vulnerability_scan"
    WEB_SCAN = "web_scan"
    SSL_SCAN = "ssl_scan"
    DNS_SCAN = "dns_scan"
    CLOUD_SCAN = "cloud_scan"
    COMPLIANCE_SCAN = "compliance_scan"
    SUBDOMAIN_ENUM = "subdomain_enum"
    SERVICE_DETECTION = "service_detection"
    OS_DETECTION = "os_detection"
    VERSION_DETECTION = "version_detection"
    SCRIPT_SCAN = "script_scan"
    AGGRESSIVE_SCAN = "aggressive_scan"
    STEALTH_SCAN = "stealth_scan"


class Capability(BaseModel):
    """Scanner capability."""

    type: CapabilityType
    name: str
    description: str = ""
    supported_target_types: list[str] = Field(default_factory=list)
    required_params: list[str] = Field(default_factory=list)
    optional_params: list[str] = Field(default_factory=list)
    max_targets: int = 1000
    max_concurrent: int = 10
    timeout_seconds: int = 3600
    resource_requirements: dict[str, Any] = Field(default_factory=dict)


class CapabilitySet(BaseModel):
    """Set of scanner capabilities."""

    capabilities: list[Capability] = Field(default_factory=list)

    @property
    def types(self) -> list[CapabilityType]:
        """Get capability types."""
        return [c.type for c in self.capabilities]

    def has_capability(self, cap_type: CapabilityType) -> bool:
        """Check if has capability.

        Args:
            cap_type: Capability type.

        Returns:
            True if has capability.
        """
        return cap_type in self.types

    def get_capability(self, cap_type: CapabilityType) -> Capability | None:
        """Get capability by type.

        Args:
            cap_type: Capability type.

        Returns:
            Capability or None.
        """
        for cap in self.capabilities:
            if cap.type == cap_type:
                return cap
        return None

    def supports_target_type(self, target_type: str) -> bool:
        """Check if any capability supports target type.

        Args:
            target_type: Target type.

        Returns:
            True if supported.
        """
        for cap in self.capabilities:
            if target_type in cap.supported_target_types:
                return True
        return False

    def merge(self, other: CapabilitySet) -> CapabilitySet:
        """Merge with another capability set.

        Args:
            other: Other capability set.

        Returns:
            Merged capability set.
        """
        merged_types = set()
        merged_caps = []

        for cap in self.capabilities + other.capabilities:
            if cap.type not in merged_types:
                merged_types.add(cap.type)
                merged_caps.append(cap)

        return CapabilitySet(capabilities=merged_caps)


class CapabilityNegotiator:
    """Negotiate capabilities between scanners and requirements.

    Example:
        negotiator = CapabilityNegotiator()
        compatible = negotiator.find_compatible_scanners(
            required_capabilities=[CapabilityType.PORT_SCAN],
            available_scanners=scanners,
        )
    """

    def find_compatible_scanners(
        self,
        required_capabilities: list[CapabilityType],
        available_scanners: list[Any],
        target_type: str | None = None,
    ) -> list[Any]:
        """Find scanners that meet capability requirements.

        Args:
            required_capabilities: Required capabilities.
            available_scanners: Available scanners.
            target_type: Optional target type filter.

        Returns:
            List of compatible scanners.
        """
        compatible = []

        for scanner in available_scanners:
            if self._scanner_meets_requirements(
                scanner, required_capabilities, target_type
            ):
                compatible.append(scanner)

        return compatible

    def _scanner_meets_requirements(
        self,
        scanner: Any,
        required_capabilities: list[CapabilityType],
        target_type: str | None = None,
    ) -> bool:
        """Check if scanner meets requirements.

        Args:
            scanner: Scanner to check.
            required_capabilities: Required capabilities.
            target_type: Target type.

        Returns:
            True if meets requirements.
        """
        metadata = scanner.metadata

        # Check target type support
        if target_type and target_type not in metadata.supported_target_types:
            return False

        # Check capabilities
        scanner_cap_types = [c.type for c in metadata.capabilities]
        for req_cap in required_capabilities:
            if req_cap not in scanner_cap_types:
                return False

        return True

    def negotiate_capabilities(
        self,
        requested: list[CapabilityType],
        available: CapabilitySet,
    ) -> list[CapabilityType]:
        """Negotiate requested vs available capabilities.

        Args:
            requested: Requested capabilities.
            available: Available capabilities.

        Returns:
            List of negotiated capabilities.
        """
        negotiated = []
        for cap_type in requested:
            if available.has_capability(cap_type):
                negotiated.append(cap_type)
        return negotiated
