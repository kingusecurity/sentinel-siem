"""OrganizationRepository port for Sentinel SIEM.

Repository interface for organization persistence.
No infrastructure dependencies - this is a port only.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import AsyncIterator

from app.domain.entities.organization import Organization, OrganizationId


class OrganizationRepository(ABC):
    """Repository interface for organizations.

    This is a port - the infrastructure layer provides
    the actual implementation.
    """

    @abstractmethod
    async def find_by_id(self, organization_id: OrganizationId) -> Organization | None:
        """Find an organization by ID."""
        ...

    @abstractmethod
    async def save(self, organization: Organization) -> None:
        """Save an organization."""
        ...

    @abstractmethod
    async def delete(self, organization_id: OrganizationId) -> None:
        """Delete an organization."""
        ...

    @abstractmethod
    async def find_all(self) -> AsyncIterator[Organization]:
        """Find all organizations."""
        ...

    @abstractmethod
    async def find_active(self) -> AsyncIterator[Organization]:
        """Find all active organizations."""
        ...

    @abstractmethod
    async def count(self) -> int:
        """Count total organizations."""
        ...

    @abstractmethod
    async def exists_by_id(self, organization_id: OrganizationId) -> bool:
        """Check if an organization exists."""
        ...

    @abstractmethod
    async def exists_by_name(self, name: str) -> bool:
        """Check if an organization with name exists."""
        ...
