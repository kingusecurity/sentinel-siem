"""Organization aggregate root for Sentinel SIEM.

Core aggregate for organizational structure. Manages users,
assets, and licensing.

No infrastructure dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.domain.common.aggregate import AggregateRoot
from app.domain.common.identifier import Identifier
from app.domain.common.exceptions import BusinessRuleError, ValidationError
from app.domain.common.constants import MAX_NAME_LENGTH
from app.domain.value_objects.email import Email


class OrganizationId(Identifier):
    """Strongly typed identifier for organizations."""
    pass


@dataclass
class Organization(AggregateRoot):
    """Organization aggregate root.

    Manages organizational structure and access.

    Business Rules:
    - An organization must have a name
    - Users must belong to an organization
    - Assets must be associated with an organization
    - Organization can have multiple licensing tiers
    """

    id: OrganizationId = field(default_factory=OrganizationId.generate)
    name: str = ""
    description: str = ""
    contact_email: Email | None = None
    user_ids: list[Identifier] = field(default_factory=list)
    asset_ids: list[Identifier] = field(default_factory=list)
    license_ids: list[Identifier] = field(default_factory=list)
    settings: dict[str, Any] = field(default_factory=dict)
    is_active: bool = True
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        """Validate the organization."""
        if not self.name:
            raise ValidationError("Organization.name", "Name cannot be empty")

        if len(self.name) > MAX_NAME_LENGTH:
            raise ValidationError(
                "Organization.name",
                f"Name exceeds maximum length of {MAX_NAME_LENGTH}"
            )

    @classmethod
    def create(
        cls,
        name: str,
        description: str = "",
        contact_email: Email | None = None,
    ) -> Organization:
        """Create a new organization.

        Args:
            name: The organization name.
            description: Optional description.
            contact_email: Optional contact email.

        Returns:
            A new Organization instance.
        """
        return cls(
            name=name,
            description=description,
            contact_email=contact_email,
        )

    def add_user(self, user_id: Identifier) -> None:
        """Add a user to the organization."""
        if user_id not in self.user_ids:
            self.user_ids.append(user_id)
            self.updated_at = datetime.now(timezone.utc)
            self.increment_version()

    def remove_user(self, user_id: Identifier) -> None:
        """Remove a user from the organization."""
        if user_id in self.user_ids:
            self.user_ids.remove(user_id)
            self.updated_at = datetime.now(timezone.utc)
            self.increment_version()

    def add_asset(self, asset_id: Identifier) -> None:
        """Add an asset to the organization."""
        if asset_id not in self.asset_ids:
            self.asset_ids.append(asset_id)
            self.updated_at = datetime.now(timezone.utc)
            self.increment_version()

    def remove_asset(self, asset_id: Identifier) -> None:
        """Remove an asset from the organization."""
        if asset_id in self.asset_ids:
            self.asset_ids.remove(asset_id)
            self.updated_at = datetime.now(timezone.utc)
            self.increment_version()

    def add_license(self, license_id: Identifier) -> None:
        """Add a license to the organization."""
        if license_id not in self.license_ids:
            self.license_ids.append(license_id)
            self.updated_at = datetime.now(timezone.utc)
            self.increment_version()

    def deactivate(self) -> None:
        """Deactivate the organization."""
        self.is_active = False
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    def activate(self) -> None:
        """Activate the organization."""
        self.is_active = True
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    def update_settings(self, settings: dict[str, Any]) -> None:
        """Update organization settings."""
        self.settings.update(settings)
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    @property
    def user_count(self) -> int:
        return len(self.user_ids)

    @property
    def asset_count(self) -> int:
        return len(self.asset_ids)

    @property
    def license_count(self) -> int:
        return len(self.license_ids)
