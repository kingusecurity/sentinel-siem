"""Asset Model for Sentinel SIEM.

Canonical asset definitions.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class AssetType(str, Enum):
    """Asset types."""

    HOST = "host"
    NETWORK = "network"
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    URL = "url"
    CLOUD_ACCOUNT = "cloud_account"
    CONTAINER = "container"
    KUBERNETES = "kubernetes"
    APPLICATION = "application"
    SERVICE = "service"
    UNKNOWN = "unknown"


class AssetCriticality(str, Enum):
    """Asset criticality levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Asset:
    """Immutable asset record.

    Asset being assessed.

    Attributes:
        asset_id: Unique asset identifier.
        asset_type: Type of asset.
        address: Asset address (IP, hostname, URL).
        hostname: Asset hostname.
        domain: Asset domain.
        ports: Open ports.
        services: Running services.
        operating_system: Operating system.
        criticality: Asset criticality.
        tags: Asset tags.
        metadata: Additional metadata.
    """

    asset_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    asset_type: AssetType = AssetType.UNKNOWN
    address: str = ""
    hostname: str = ""
    domain: str = ""
    ports: list[int] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    operating_system: str = ""
    criticality: AssetCriticality = AssetCriticality.UNKNOWN
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def has_hostname(self) -> bool:
        """Check if has hostname."""
        return bool(self.hostname)

    @property
    def has_ports(self) -> bool:
        """Check if has ports."""
        return bool(self.ports)

    def has_service(self, service: str) -> bool:
        """Check if running service.

        Args:
            service: Service name.

        Returns:
            True if running service.
        """
        return service.lower() in [s.lower() for s in self.services]

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "asset_id": self.asset_id,
            "asset_type": self.asset_type.value,
            "address": self.address,
            "hostname": self.hostname,
            "domain": self.domain,
            "ports": self.ports,
            "services": self.services,
            "operating_system": self.operating_system,
            "criticality": self.criticality.value,
            "tags": self.tags,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Asset:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            Asset instance.
        """
        return cls(
            asset_id=data.get("asset_id", str(uuid.uuid4())),
            asset_type=AssetType(data.get("asset_type", "unknown")),
            address=data.get("address", ""),
            hostname=data.get("hostname", ""),
            domain=data.get("domain", ""),
            ports=data.get("ports", []),
            services=data.get("services", []),
            operating_system=data.get("operating_system", ""),
            criticality=AssetCriticality(data.get("criticality", "unknown")),
            tags=data.get("tags", []),
            metadata=data.get("metadata", {}),
        )
