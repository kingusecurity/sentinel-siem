"""Organization Commands for Sentinel SIEM.

Commands for organization operations.
No infrastructure dependencies.

Example:
    command = CreateOrganizationCommand(
        name="Acme Corporation",
        contact_email="admin@acme.com"
    )
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.application.common.command import Command


@dataclass(frozen=True)
class CreateOrganizationCommand(Command[str]):
    """Command to create a new organization."""

    name: str = ""
    description: str = ""
    contact_email: str = ""


@dataclass(frozen=True)
class UpdateOrganizationCommand(Command[None]):
    """Command to update an organization."""

    organization_id: str = ""
    name: str | None = None
    description: str | None = None
    contact_email: str | None = None


@dataclass(frozen=True)
class DeleteOrganizationCommand(Command[None]):
    """Command to delete an organization."""

    organization_id: str = ""


@dataclass(frozen=True)
class AddUserToOrganizationCommand(Command[None]):
    """Command to add a user to an organization."""

    organization_id: str = ""
    user_id: str = ""


@dataclass(frozen=True)
class RemoveUserFromOrganizationCommand(Command[None]):
    """Command to remove a user from an organization."""

    organization_id: str = ""
    user_id: str = ""


@dataclass(frozen=True)
class AddAssetToOrganizationCommand(Command[None]):
    """Command to add an asset to an organization."""

    organization_id: str = ""
    asset_id: str = ""


@dataclass(frozen=True)
class RemoveAssetFromOrganizationCommand(Command[None]):
    """Command to remove an asset from an organization."""

    organization_id: str = ""
    asset_id: str = ""


@dataclass(frozen=True)
class DeactivateOrganizationCommand(Command[None]):
    """Command to deactivate an organization."""

    organization_id: str = ""


@dataclass(frozen=True)
class ActivateOrganizationCommand(Command[None]):
    """Command to activate an organization."""

    organization_id: str = ""


@dataclass(frozen=True)
class UpdateOrganizationSettingsCommand(Command[None]):
    """Command to update organization settings."""

    organization_id: str = ""
    settings: dict[str, str] = field(default_factory=dict)
