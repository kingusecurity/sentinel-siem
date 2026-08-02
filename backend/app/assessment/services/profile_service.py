"""Profile Service for Sentinel SIEM.

Service for assessment profile management.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.assessment.models.profile import (
    AssessmentProfile,
    ProfileType,
    ScannerType,
)

logger = structlog.get_logger()


class ProfileService:
    """Profile management service.

    Provides operations for managing assessment profiles.

    Example:
        service = ProfileService(session)
        profile = await service.create_profile(data)
        profiles = await service.get_profiles(organization_id)
    """

    def __init__(self, session: AsyncSession) -> None:
        """Initialize service.

        Args:
            session: Database session.
        """
        self._session = session

    async def get_profile(self, profile_id: uuid.UUID) -> AssessmentProfile | None:
        """Get profile by ID.

        Args:
            profile_id: Profile ID.

        Returns:
            Profile or None.
        """
        query = select(AssessmentProfile).where(AssessmentProfile.id == profile_id)
        result = await self._session.execute(query)
        return result.scalar_one_or_none()

    async def get_profiles(
        self,
        organization_id: uuid.UUID | None = None,
        profile_type: ProfileType | None = None,
        include_system: bool = True,
        active_only: bool = True,
    ) -> list[AssessmentProfile]:
        """Get profiles.

        Args:
            organization_id: Filter by organization.
            profile_type: Filter by type.
            include_system: Include system profiles.
            active_only: Only active profiles.

        Returns:
            List of profiles.
        """
        query = select(AssessmentProfile)

        if organization_id:
            # Get org profiles + system profiles
            query = query.where(
                (AssessmentProfile.organization_id == organization_id)
                | (AssessmentProfile.is_system == True)
            )
        elif not include_system:
            query = query.where(AssessmentProfile.is_system == False)

        if profile_type:
            query = query.where(AssessmentProfile.profile_type == profile_type)

        if active_only:
            query = query.where(AssessmentProfile.is_active == True)

        query = query.order_by(AssessmentProfile.name)

        result = await self._session.execute(query)
        return list(result.scalars().all())

    async def create_profile(
        self,
        data: dict[str, Any],
        created_by: uuid.UUID,
    ) -> AssessmentProfile:
        """Create new profile.

        Args:
            data: Profile data.
            created_by: User ID.

        Returns:
            Created profile.
        """
        profile = AssessmentProfile(
            name=data["name"],
            description=data.get("description"),
            profile_type=data.get("profile_type", ProfileType.CUSTOM),
            organization_id=data.get("organization_id"),
            is_system=False,
            is_active=True,
            scanners=data.get("scanners", []),
            config=data.get("config"),
            tags=data.get("tags"),
            created_by=created_by,
        )

        self._session.add(profile)
        await self._session.flush()

        logger.info(
            "profile_created",
            profile_id=str(profile.id),
            name=profile.name,
            profile_type=profile.profile_type,
        )

        return profile

    async def update_profile(
        self,
        profile_id: uuid.UUID,
        data: dict[str, Any],
    ) -> AssessmentProfile | None:
        """Update profile.

        Args:
            profile_id: Profile ID.
            data: Update data.

        Returns:
            Updated profile or None.
        """
        profile = await self.get_profile(profile_id)
        if not profile:
            return None

        if profile.is_system:
            raise ValueError("Cannot modify system profiles")

        for key, value in data.items():
            if hasattr(profile, key) and value is not None:
                setattr(profile, key, value)

        # Increment version on scanner changes
        if "scanners" in data:
            profile.version += 1

        await self._session.flush()

        logger.info(
            "profile_updated",
            profile_id=str(profile_id),
            version=profile.version,
        )

        return profile

    async def delete_profile(self, profile_id: uuid.UUID) -> bool:
        """Delete profile.

        Args:
            profile_id: Profile ID.

        Returns:
            True if deleted.
        """
        profile = await self.get_profile(profile_id)
        if not profile:
            return False

        if profile.is_system:
            raise ValueError("Cannot delete system profiles")

        await self._session.delete(profile)
        await self._session.flush()

        logger.info(
            "profile_deleted",
            profile_id=str(profile_id),
        )

        return True

    async def get_system_profiles(self) -> list[AssessmentProfile]:
        """Get all system profiles.

        Returns:
            List of system profiles.
        """
        query = select(AssessmentProfile).where(
            AssessmentProfile.is_system == True,
            AssessmentProfile.is_active == True,
        ).order_by(AssessmentProfile.name)

        result = await self._session.execute(query)
        return list(result.scalars().all())

    async def clone_profile(
        self,
        profile_id: uuid.UUID,
        new_name: str,
        organization_id: uuid.UUID,
        created_by: uuid.UUID,
    ) -> AssessmentProfile:
        """Clone a profile.

        Args:
            profile_id: Profile to clone.
            new_name: New profile name.
            organization_id: Target organization.
            created_by: User ID.

        Returns:
            Cloned profile.
        """
        source = await self.get_profile(profile_id)
        if not source:
            raise ValueError(f"Profile not found: {profile_id}")

        cloned_data = {
            "name": new_name,
            "description": f"Cloned from {source.name}",
            "profile_type": source.profile_type,
            "organization_id": organization_id,
            "scanners": source.scanners.copy() if source.scanners else [],
            "config": source.config.copy() if source.config else None,
            "tags": source.tags.copy() if source.tags else None,
        }

        return await self.create_profile(cloned_data, created_by)

    def get_scanner_types_for_profile(self, profile: AssessmentProfile) -> list[ScannerType]:
        """Get scanner types required by profile.

        Args:
            profile: Assessment profile.

        Returns:
            List of scanner types.
        """
        return profile.scanner_types
