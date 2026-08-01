"""Asset Mapper for Sentinel SIEM.

Maps between Asset ORM model and domain entity.
No business rules - pure mapping logic.
"""

from __future__ import annotations

import uuid
from typing import Any

from app.infrastructure.models.asset import AssetModel
from app.domain.entities.asset import Asset, AssetId
from app.domain.value_objects.hostname import Hostname
from app.domain.value_objects.ip_address import IPAddress
from app.domain.value_objects.mac_address import MACAddress
from app.domain.value_objects.asset_type import AssetType, AssetCategory


class AssetMapper:
    """Mapper for Asset model and domain entity."""

    @staticmethod
    def to_domain(model: AssetModel) -> Asset:
        """Convert ORM model to domain entity.

        Args:
            model: The ORM model.

        Returns:
            Domain entity.
        """
        hostname = Hostname(model.hostname) if model.hostname else None
        ip_address = IPAddress(model.ip_address) if model.ip_address else None
        mac_address = MACAddress(model.mac_address) if model.mac_address else None

        asset_type = None
        if model.asset_type:
            category = AssetType._classify(model.asset_type)
            asset_type = AssetType(model.asset_type, category)

        asset = Asset(
            id=AssetId(str(model.id)),
            hostname=hostname,
            ip_address=ip_address,
            mac_address=mac_address,
            asset_type=asset_type,
            name=model.name,
            description=model.description or "",
            is_critical=model.is_critical,
            metadata=model.metadata_json or {},
            created_at=model.created_at,
            updated_at=model.updated_at,
        )

        asset._version = model.version
        return asset

    @staticmethod
    def to_model(entity: Asset) -> AssetModel:
        """Convert domain entity to ORM model.

        Args:
            entity: The domain entity.

        Returns:
            ORM model.
        """
        return AssetModel(
            id=uuid.UUID(str(entity.id)),
            hostname=str(entity.hostname) if entity.hostname else None,
            ip_address=str(entity.ip_address) if entity.ip_address else None,
            mac_address=str(entity.mac_address) if entity.mac_address else None,
            asset_type=str(entity.asset_type) if entity.asset_type else None,
            name=entity.name,
            description=entity.description,
            is_critical=entity.is_critical,
            metadata_json=entity.metadata if entity.metadata else None,
            created_at=entity.created_at,
            updated_at=entity.updated_at,
            version=entity.version,
        )

    @staticmethod
    def update_model(model: AssetModel, entity: Asset) -> AssetModel:
        """Update ORM model from domain entity.

        Args:
            model: The existing ORM model.
            entity: The domain entity with updates.

        Returns:
            Updated ORM model.
        """
        model.hostname = str(entity.hostname) if entity.hostname else None
        model.ip_address = str(entity.ip_address) if entity.ip_address else None
        model.mac_address = str(entity.mac_address) if entity.mac_address else None
        model.asset_type = str(entity.asset_type) if entity.asset_type else None
        model.name = entity.name
        model.description = entity.description
        model.is_critical = entity.is_critical
        model.metadata_json = entity.metadata if entity.metadata else None
        model.updated_at = entity.updated_at
        model.version = entity.version
        return model
