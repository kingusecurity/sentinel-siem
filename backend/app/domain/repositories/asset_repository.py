"""AssetRepository port for Sentinel SIEM.

Repository interface for asset persistence.
No infrastructure dependencies - this is a port only.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import AsyncIterator

from app.domain.entities.asset import Asset, AssetId
from app.domain.value_objects.hostname import Hostname
from app.domain.value_objects.ip_address import IPAddress


class AssetRepository(ABC):
    """Repository interface for assets.

    This is a port - the infrastructure layer provides
    the actual implementation.
    """

    @abstractmethod
    async def find_by_id(self, asset_id: AssetId) -> Asset | None:
        """Find an asset by ID."""
        ...

    @abstractmethod
    async def save(self, asset: Asset) -> None:
        """Save an asset."""
        ...

    @abstractmethod
    async def delete(self, asset_id: AssetId) -> None:
        """Delete an asset."""
        ...

    @abstractmethod
    async def find_all(self) -> AsyncIterator[Asset]:
        """Find all assets."""
        ...

    @abstractmethod
    async def find_by_hostname(self, hostname: Hostname) -> Asset | None:
        """Find an asset by hostname."""
        ...

    @abstractmethod
    async def find_by_ip(self, ip_address: IPAddress) -> Asset | None:
        """Find an asset by IP address."""
        ...

    @abstractmethod
    async def find_critical(self) -> AsyncIterator[Asset]:
        """Find all critical assets."""
        ...

    @abstractmethod
    async def count(self) -> int:
        """Count total assets."""
        ...

    @abstractmethod
    async def exists_by_id(self, asset_id: AssetId) -> bool:
        """Check if an asset exists."""
        ...
