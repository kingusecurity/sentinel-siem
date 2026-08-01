"""Asset Application Service for Sentinel SIEM.

Orchestrates asset operations.
No infrastructure dependencies.

Example:
    service = AssetService(
        asset_repo=asset_repo,
        event_publisher=event_publisher
    )
    asset_id = await service.register_asset(command)
"""

from __future__ import annotations

from typing import Any

from app.application.common.result import Result, ResultFactory
from app.application.common.pagination import PaginationParams, PagedResult
from app.application.commands.asset import (
    RegisterAssetCommand,
    UpdateAssetCommand,
    DeleteAssetCommand,
    MarkAssetCriticalCommand,
    MarkAssetNotCriticalCommand,
)
from app.application.queries.asset import (
    GetAssetByIdQuery,
    ListAssetsQuery,
    SearchAssetsQuery,
    GetCriticalAssetsQuery,
)
from app.domain.entities.asset import Asset, AssetId
from app.domain.value_objects.hostname import Hostname
from app.domain.value_objects.ip_address import IPAddress
from app.domain.value_objects.mac_address import MACAddress
from app.domain.value_objects.asset_type import AssetType, AssetCategory
from app.domain.repositories.asset_repository import AssetRepository
from app.domain.events.publisher import EventPublisher


class AssetService:
    """Application service for asset operations.

    Responsibilities:
    - Coordinate repository access
    - Coordinate domain services
    - Publish events
    - Handle transactions
    """

    def __init__(
        self,
        asset_repo: AssetRepository,
        event_publisher: EventPublisher,
    ) -> None:
        """Initialize the service.

        Args:
            asset_repo: The asset repository port.
            event_publisher: The event publisher port.
        """
        self._asset_repo = asset_repo
        self._event_publisher = event_publisher

    async def register_asset(
        self, command: RegisterAssetCommand
    ) -> Result[str]:
        """Register a new asset.

        Args:
            command: The register asset command.

        Returns:
            Result with the asset ID.
        """
        try:
            # Create value objects
            hostname = Hostname(command.hostname) if command.hostname else None
            ip_address = IPAddress(command.ip_address) if command.ip_address else None
            mac_address = MACAddress(command.mac_address) if command.mac_address else None

            # Create asset type
            asset_type = None
            if command.asset_type:
                category = AssetType._classify(command.asset_type)
                asset_type = AssetType(command.asset_type, category)

            # Create domain entity
            asset = Asset.create(
                hostname=hostname,
                ip_address=ip_address,
                asset_type=asset_type,
                name=command.name,
            )

            if mac_address:
                asset.mac_address = mac_address

            if command.is_critical:
                asset.mark_critical()

            # Add metadata
            asset.metadata.update(command.metadata)

            # Save to repository
            await self._asset_repo.save(asset)

            return ResultFactory.ok(str(asset.id))

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def update_asset(
        self, command: UpdateAssetCommand
    ) -> Result[None]:
        """Update an asset.

        Args:
            command: The update asset command.

        Returns:
            Result indicating success or failure.
        """
        try:
            asset_id = AssetId.from_value(command.asset_id)
            asset = await self._asset_repo.find_by_id(asset_id)

            if asset is None:
                return ResultFactory.fail(f"Asset not found: {command.asset_id}")

            # Update fields if provided
            if command.hostname is not None:
                asset.hostname = Hostname(command.hostname)

            if command.ip_address is not None:
                asset.ip_address = IPAddress(command.ip_address)

            if command.mac_address is not None:
                asset.mac_address = MACAddress(command.mac_address)

            if command.asset_type is not None:
                category = AssetType._classify(command.asset_type)
                asset.asset_type = AssetType(command.asset_type, category)

            if command.name is not None:
                asset.name = command.name

            if command.is_critical is not None:
                if command.is_critical:
                    asset.mark_critical()
                else:
                    asset.mark_not_critical()

            await self._asset_repo.save(asset)
            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def delete_asset(
        self, command: DeleteAssetCommand
    ) -> Result[None]:
        """Delete an asset.

        Args:
            command: The delete asset command.

        Returns:
            Result indicating success or failure.
        """
        try:
            asset_id = AssetId.from_value(command.asset_id)
            await self._asset_repo.delete(asset_id)
            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def mark_critical(
        self, command: MarkAssetCriticalCommand
    ) -> Result[None]:
        """Mark an asset as critical.

        Args:
            command: The mark asset critical command.

        Returns:
            Result indicating success or failure.
        """
        try:
            asset_id = AssetId.from_value(command.asset_id)
            asset = await self._asset_repo.find_by_id(asset_id)

            if asset is None:
                return ResultFactory.fail(f"Asset not found: {command.asset_id}")

            asset.mark_critical()
            await self._asset_repo.save(asset)
            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def mark_not_critical(
        self, command: MarkAssetNotCriticalCommand
    ) -> Result[None]:
        """Mark an asset as not critical.

        Args:
            command: The mark asset not critical command.

        Returns:
            Result indicating success or failure.
        """
        try:
            asset_id = AssetId.from_value(command.asset_id)
            asset = await self._asset_repo.find_by_id(asset_id)

            if asset is None:
                return ResultFactory.fail(f"Asset not found: {command.asset_id}")

            asset.mark_not_critical()
            await self._asset_repo.save(asset)
            return ResultFactory.ok(None)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def get_asset(
        self, query: GetAssetByIdQuery
    ) -> Result[dict | None]:
        """Get an asset by ID.

        Args:
            query: The get asset query.

        Returns:
            Result with the asset data.
        """
        try:
            asset_id = AssetId.from_value(query.asset_id)
            asset = await self._asset_repo.find_by_id(asset_id)

            if asset is None:
                return ResultFactory.ok(None)

            data = {
                "id": str(asset.id),
                "hostname": str(asset.hostname) if asset.hostname else None,
                "ip_address": str(asset.ip_address) if asset.ip_address else None,
                "mac_address": str(asset.mac_address) if asset.mac_address else None,
                "asset_type": str(asset.asset_type) if asset.asset_type else None,
                "name": asset.name,
                "is_critical": asset.is_critical,
                "created_at": asset.created_at.isoformat(),
                "updated_at": asset.updated_at.isoformat(),
            }

            return ResultFactory.ok(data)

        except Exception as e:
            return ResultFactory.fail(str(e))

    async def list_assets(
        self, query: ListAssetsQuery
    ) -> Result[PagedResult[dict]]:
        """List assets with pagination.

        Args:
            query: The list assets query.

        Returns:
            Result with paginated assets.
        """
        try:
            assets = []
            async for asset in self._asset_repo.find_all():
                assets.append({
                    "id": str(asset.id),
                    "hostname": str(asset.hostname) if asset.hostname else None,
                    "ip_address": str(asset.ip_address) if asset.ip_address else None,
                    "asset_type": str(asset.asset_type) if asset.asset_type else None,
                    "name": asset.name,
                    "is_critical": asset.is_critical,
                    "created_at": asset.created_at.isoformat(),
                })

            start = query.pagination.offset
            end = start + query.pagination.page_size
            paginated = assets[start:end]

            result = PagedResult(
                items=paginated,
                total=len(assets),
                params=query.pagination,
            )

            return ResultFactory.ok(result)

        except Exception as e:
            return ResultFactory.fail(str(e))
