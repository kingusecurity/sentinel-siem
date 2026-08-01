"""Asset Commands for Sentinel SIEM.

Commands for asset operations.
No infrastructure dependencies.

Example:
    command = RegisterAssetCommand(
        hostname="web-server-01",
        ip_address="192.168.1.100",
        asset_type="server"
    )
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.application.common.command import Command


@dataclass(frozen=True)
class RegisterAssetCommand(Command[str]):
    """Command to register a new asset."""

    hostname: str | None = None
    ip_address: str | None = None
    mac_address: str | None = None
    asset_type: str = "unknown"
    name: str = ""
    is_critical: bool = False
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class UpdateAssetCommand(Command[None]):
    """Command to update an asset."""

    asset_id: str = ""
    hostname: str | None = None
    ip_address: str | None = None
    mac_address: str | None = None
    asset_type: str | None = None
    name: str | None = None
    is_critical: bool | None = None


@dataclass(frozen=True)
class DeleteAssetCommand(Command[None]):
    """Command to delete an asset."""

    asset_id: str = ""


@dataclass(frozen=True)
class MarkAssetCriticalCommand(Command[None]):
    """Command to mark an asset as critical."""

    asset_id: str = ""


@dataclass(frozen=True)
class MarkAssetNotCriticalCommand(Command[None]):
    """Command to mark an asset as not critical."""

    asset_id: str = ""


@dataclass(frozen=True)
class BulkRegisterAssetsCommand(Command[list[str]]):
    """Command to bulk register assets."""

    assets: list[RegisterAssetCommand] = field(default_factory=list)
