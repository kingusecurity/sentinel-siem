"""License entity for Sentinel SIEM.

Represents a software license for the platform.
No infrastructure dependencies.

Example:
    license = License.create(
        name="Enterprise License",
        license_type=LicenseType.ENTERPRISE,
        max_users=100
    )
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from app.domain.common.entity import Entity
from app.domain.common.identifier import Identifier
from app.domain.common.exceptions import BusinessRuleError, ValidationError
from app.domain.common.constants import MAX_NAME_LENGTH
from app.domain.common.money import Money


class LicenseId(Identifier):
    """Strongly typed identifier for licenses."""
    pass


class LicenseType(Enum):
    """License type enumeration."""
    FREE = "free"
    STANDARD = "standard"
    PROFESSIONAL = "professional"
    ENTERPRISE = "enterprise"
    TRIAL = "trial"


@dataclass
class License(Entity):
    """License entity.

    Represents a software license with usage limits.

    Business Rules:
    - A license must have a name and type
    - License cannot exceed user limit
    - License cannot exceed asset limit
    - Expired licenses cannot be used
    """

    id: LicenseId = field(default_factory=LicenseId.generate)
    name: str = ""
    license_type: LicenseType = LicenseType.FREE
    max_users: int = 0
    max_assets: int = 0
    current_users: int = 0
    current_assets: int = 0
    price: Money | None = None
    expires_at: datetime | None = None
    features: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        """Validate the license."""
        if not self.name:
            raise ValidationError("License.name", "Name cannot be empty")

        if len(self.name) > MAX_NAME_LENGTH:
            raise ValidationError(
                "License.name",
                f"Name exceeds maximum length of {MAX_NAME_LENGTH}"
            )

        if self.max_users < 0:
            raise ValidationError("License.max_users", "Cannot be negative")

        if self.max_assets < 0:
            raise ValidationError("License.max_assets", "Cannot be negative")

    @classmethod
    def create(
        cls,
        name: str,
        license_type: LicenseType = LicenseType.FREE,
        max_users: int = 10,
        max_assets: int = 100,
        expires_at: datetime | None = None,
    ) -> License:
        """Create a new license.

        Args:
            name: The license name.
            license_type: The license type.
            max_users: Maximum allowed users.
            max_assets: Maximum allowed assets.
            expires_at: Optional expiration date.

        Returns:
            A new License instance.
        """
        return cls(
            name=name,
            license_type=license_type,
            max_users=max_users,
            max_assets=max_assets,
            expires_at=expires_at,
        )

    @property
    def is_expired(self) -> bool:
        """Check if the license is expired."""
        if self.expires_at is None:
            return False
        return datetime.now(timezone.utc) > self.expires_at

    @property
    def is_valid(self) -> bool:
        """Check if the license is valid."""
        return not self.is_expired

    @property
    def has_user_capacity(self) -> bool:
        """Check if the license has available user slots."""
        return self.current_users < self.max_users

    @property
    def has_asset_capacity(self) -> bool:
        """Check if the license has available asset slots."""
        return self.current_assets < self.max_assets

    @property
    def user_utilization(self) -> float:
        """Get user utilization percentage."""
        if self.max_users == 0:
            return 0.0
        return (self.current_users / self.max_users) * 100

    @property
    def asset_utilization(self) -> float:
        """Get asset utilization percentage."""
        if self.max_assets == 0:
            return 0.0
        return (self.current_assets / self.max_assets) * 100

    def add_user(self) -> None:
        """Add a user to the license.

        Raises:
            BusinessRuleError: If user limit reached.
        """
        if not self.has_user_capacity:
            raise BusinessRuleError(
                "license_add_user",
                "User limit reached"
            )
        self.current_users += 1
        self.updated_at = datetime.now(timezone.utc)

    def remove_user(self) -> None:
        """Remove a user from the license."""
        if self.current_users > 0:
            self.current_users -= 1
            self.updated_at = datetime.now(timezone.utc)

    def add_asset(self) -> None:
        """Add an asset to the license.

        Raises:
            BusinessRuleError: If asset limit reached.
        """
        if not self.has_asset_capacity:
            raise BusinessRuleError(
                "license_add_asset",
                "Asset limit reached"
            )
        self.current_assets += 1
        self.updated_at = datetime.now(timezone.utc)

    def remove_asset(self) -> None:
        """Remove an asset from the license."""
        if self.current_assets > 0:
            self.current_assets -= 1
            self.updated_at = datetime.now(timezone.utc)

    def has_feature(self, feature: str) -> bool:
        """Check if the license includes a feature."""
        return feature in self.features

    def add_feature(self, feature: str) -> None:
        """Add a feature to the license."""
        if feature not in self.features:
            self.features.append(feature)
            self.updated_at = datetime.now(timezone.utc)
