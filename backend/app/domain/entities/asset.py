"""Asset entity for Sentinel SIEM.

Represents a IT asset being monitored or assessed.
No infrastructure dependencies.

Example:
    asset = Asset.create(
        hostname=Hostname("web-server-01"),
        asset_type=AssetType.server()
    )
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.domain.common.entity import Entity
from app.domain.common.identifier import Identifier
from app.domain.common.exceptions import BusinessRuleError, ValidationError
from app.domain.common.constants import MAX_NAME_LENGTH
from app.domain.value_objects.hostname import Hostname
from app.domain.value_objects.ip_address import IPAddress
from app.domain.value_objects.mac_address import MACAddress
from app.domain.value_objects.asset_type import AssetType


class AssetId(Identifier):
    """Strongly typed identifier for assets."""
    pass


@dataclass
class Asset(Entity):
    """Asset entity.

    Represents an IT asset in the environment.

    Business Rules:
    - An asset must have a hostname or IP address
    - Asset type must be valid
    - Critical assets require additional monitoring
    """

    id: AssetId = field(default_factory=AssetId.generate)
    hostname: Hostname | None = None
    ip_address: IPAddress | None = None
    mac_address: MACAddress | None = None
    asset_type: AssetType | None = None
    name: str = ""
    description: str = ""
    is_critical: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        """Validate the asset."""
        if not self.hostname and not self.ip_address:
            raise ValidationError(
                "Asset",
                "Asset must have either a hostname or IP address"
            )

    @classmethod
    def create(
        cls,
        hostname: Hostname | None = None,
        ip_address: IPAddress | None = None,
        asset_type: AssetType | None = None,
        name: str = "",
    ) -> Asset:
        """Create a new asset.

        Args:
            hostname: The asset hostname.
            ip_address: The asset IP address.
            asset_type: The asset type.
            name: Optional display name.

        Returns:
            A new Asset instance.
        """
        return cls(
            hostname=hostname,
            ip_address=ip_address,
            asset_type=asset_type,
            name=name or (hostname.value if hostname else str(ip_address)),
        )

    @property
    def display_name(self) -> str:
        """Get the display name."""
        return self.name or self.hostname?.value or str(self.ip_address) if self.hostname or self.ip_address else "Unknown"

    @property
    def has_hostname(self) -> bool:
        return self.hostname is not None

    @property
    def has_ip(self) -> bool:
        return self.ip_address is not None

    @property
    def is_private(self) -> bool:
        """Check if the asset has a private IP."""
        return self.ip_address.is_private if self.ip_address else False

    def update_ip(self, ip_address: IPAddress) -> None:
        """Update the asset's IP address."""
        self.ip_address = ip_address
        self.updated_at = datetime.now(timezone.utc)

    def mark_critical(self) -> None:
        """Mark the asset as critical."""
        self.is_critical = True
        self.updated_at = datetime.now(timezone.utc)

    def mark_not_critical(self) -> None:
        """Mark the asset as not critical."""
        self.is_critical = False
        self.updated_at = datetime.now(timezone.utc)
