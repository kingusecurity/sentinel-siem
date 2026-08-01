"""AssetFactory for Sentinel SIEM.

Factory for creating Asset entities with validation.
No infrastructure dependencies.

Example:
    factory = AssetFactory()
    asset = factory.create(
        hostname=Hostname("web-server-01"),
        asset_type=AssetType.server()
    )
"""

from __future__ import annotations

from typing import Any

from app.domain.common.factory import Factory
from app.domain.entities.asset import Asset, AssetId
from app.domain.value_objects.hostname import Hostname
from app.domain.value_objects.ip_address import IPAddress
from app.domain.value_objects.mac_address import MACAddress
from app.domain.value_objects.asset_type import AssetType


class AssetFactory(Factory[Asset]):
    """Factory for creating Asset entities.

    Handles complex initialization and validation.

    Business Rules:
    - Asset must have hostname or IP address
    - Asset type should be specified
    """

    def create(
        self,
        hostname: str | None = None,
        ip_address: str | None = None,
        mac_address: str | None = None,
        asset_type: str | None = None,
        name: str = "",
        is_critical: bool = False,
        **kwargs: Any,
    ) -> Asset:
        """Create a new asset.

        Args:
            hostname: The asset hostname.
            ip_address: The asset IP address.
            mac_address: The asset MAC address.
            asset_type: The asset type string.
            name: Optional display name.
            is_critical: Whether the asset is critical.

        Returns:
            A new Asset instance.
        """
        host = Hostname(hostname) if hostname else None
        ip = IPAddress(ip_address) if ip_address else None
        mac = MACAddress(mac_address) if mac_address else None
        a_type = AssetType(asset_type, AssetType._classify(asset_type)) if asset_type else None

        asset = Asset.create(
            hostname=host,
            ip_address=ip,
            asset_type=a_type,
            name=name,
        )

        if mac:
            asset.mac_address = mac

        if is_critical:
            asset.mark_critical()

        return asset

    def create_server(
        self,
        hostname: str,
        ip_address: str | None = None,
    ) -> Asset:
        """Create a server asset.

        Args:
            hostname: The server hostname.
            ip_address: Optional IP address.

        Returns:
            A new server Asset.
        """
        return self.create(
            hostname=hostname,
            ip_address=ip_address,
            asset_type="server",
            is_critical=True,
        )

    def create_workstation(
        self,
        hostname: str,
        ip_address: str | None = None,
    ) -> Asset:
        """Create a workstation asset."""
        return self.create(
            hostname=hostname,
            ip_address=ip_address,
            asset_type="workstation",
            is_critical=False,
        )
