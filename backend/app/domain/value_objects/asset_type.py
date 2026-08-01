"""AssetType value object for Sentinel SIEM.

Immutable value object for asset types with classification.
No infrastructure dependencies.

Example:
    asset_type = AssetType.SERVER
    if asset_type.is_critical:
        print("Critical asset type")
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from app.domain.common.value_object import ValueObject
from app.domain.common.exceptions import ValidationError


class AssetCategory(Enum):
    """Asset classification categories."""

    INFRASTRUCTURE = "infrastructure"
    APPLICATION = "application"
    DATA = "data"
    NETWORK = "network"
    ENDPOINT = "endpoint"
    CLOUD = "cloud"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class AssetType(ValueObject):
    """Immutable value object for asset types.

    Attributes:
        value: The asset type string.
        category: The asset classification category.
    """

    value: str
    category: AssetCategory

    def __post_init__(self) -> None:
        """Validate the asset type."""
        if not self.value:
            raise ValidationError("AssetType", "Asset type cannot be empty")

        if len(self.value) > 100:
            raise ValidationError("AssetType", "Asset type too long")

        # Normalize to lowercase
        object.__setattr__(self, "value", self.value.lower().strip())

        # Auto-classify if category not provided
        if not hasattr(self, '_category') or self.category is None:
            category = self._classify(self.value)
            object.__setattr__(self, "category", category)

    @staticmethod
    def _classify(asset_type: str) -> AssetCategory:
        """Classify an asset type into a category."""
        infrastructure = {"server", "router", "switch", "firewall", "load_balancer"}
        application = {"web_app", "api", "database", "microservice", "service"}
        data = {"file_server", "backup", "storage", "nas", "san"}
        network = {"network", "vpn", "gateway", "proxy", "dns"}
        endpoint = {"workstation", "laptop", "mobile", "iot", "printer"}
        cloud = {"vm", "container", "serverless", "saas", "paas", "iaas"}

        if asset_type in infrastructure:
            return AssetCategory.INFRASTRUCTURE
        elif asset_type in application:
            return AssetCategory.APPLICATION
        elif asset_type in data:
            return AssetCategory.DATA
        elif asset_type in network:
            return AssetCategory.NETWORK
        elif asset_type in endpoint:
            return AssetCategory.ENDPOINT
        elif asset_type in cloud:
            return AssetCategory.CLOUD
        else:
            return AssetCategory.UNKNOWN

    @property
    def is_infrastructure(self) -> bool:
        return self.category == AssetCategory.INFRASTRUCTURE

    @property
    def is_application(self) -> bool:
        return self.category == AssetCategory.APPLICATION

    @property
    def is_data(self) -> bool:
        return self.category == AssetCategory.DATA

    @property
    def is_network(self) -> bool:
        return self.category == AssetCategory.NETWORK

    @property
    def is_endpoint(self) -> bool:
        return self.category == AssetCategory.ENDPOINT

    @property
    def is_cloud(self) -> bool:
        return self.category == AssetCategory.CLOUD

    @property
    def is_critical(self) -> bool:
        """Check if this asset type is typically critical."""
        return self.category in {
            AssetCategory.INFRASTRUCTURE,
            AssetCategory.APPLICATION,
            AssetCategory.DATA,
        }

    def __str__(self) -> str:
        return self.value

    def __repr__(self) -> str:
        return f"AssetType('{self.value}')"

    # Pre-defined asset types
    @classmethod
    def server(cls) -> AssetType:
        return cls("server", AssetCategory.INFRASTRUCTURE)

    @classmethod
    def workstation(cls) -> AssetType:
        return cls("workstation", AssetCategory.ENDPOINT)

    @classmethod
    def network_device(cls) -> AssetType:
        return cls("router", AssetCategory.NETWORK)

    @classmethod
    def database(cls) -> AssetType:
        return cls("database", AssetCategory.APPLICATION)

    @classmethod
    def web_application(cls) -> AssetType:
        return cls("web_app", AssetCategory.APPLICATION)
