"""Permission Service for Sentinel SIEM.

Manages permission assignments and queries.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog

from app.authorization.models.permission_assignment import PermissionAssignment
from app.authorization.audit.authorization_audit import AuthorizationAuditLogger

logger = structlog.get_logger()


class PermissionService:
    """Manages permission assignments.

    Example:
        perm_service = PermissionService(session, audit)
        await perm_service.assign_permission(user_id, permission_id)
    """

    def __init__(
        self,
        session: Any,
        audit_logger: AuthorizationAuditLogger | None = None,
    ) -> None:
        """Initialize permission service.

        Args:
            session: Database session.
            audit_logger: Audit logger.
        """
        self._session = session
        self._audit = audit_logger

    async def assign_permission(
        self,
        user_id: uuid.UUID,
        permission_id: uuid.UUID,
        assigned_by: uuid.UUID | None = None,
        organization_id: uuid.UUID | None = None,
        expires_at: Any = None,
    ) -> PermissionAssignment:
        """Assign a permission to a user.

        Args:
            user_id: User ID.
            permission_id: Permission ID.
            assigned_by: Assigner user ID.
            organization_id: Organization scope.
            expires_at: Expiration timestamp.

        Returns:
            Created assignment.
        """
        assignment = PermissionAssignment.create(
            user_id=user_id,
            permission_id=permission_id,
            assigned_by=assigned_by,
            organization_id=organization_id,
            expires_at=expires_at,
        )

        self._session.add(assignment)
        await self._session.commit()

        # Audit log
        if self._audit:
            await self._audit.log_permission_assigned(
                user_id=user_id,
                permission_id=permission_id,
                assigned_by=assigned_by,
            )

        logger.info(
            "Permission assigned",
            user_id=str(user_id),
            permission_id=str(permission_id),
        )

        return assignment

    async def revoke_permission(
        self,
        assignment_id: uuid.UUID,
        revoked_by: uuid.UUID | None = None,
    ) -> bool:
        """Revoke a permission assignment.

        Args:
            assignment_id: Assignment ID.
            revoked_by: User revoking the permission.

        Returns:
            True if revoked.
        """
        from sqlalchemy import select

        query = select(PermissionAssignment).where(
            PermissionAssignment.id == assignment_id
        )
        result = await self._session.execute(query)
        assignment = result.scalar_one_or_none()

        if assignment is None:
            return False

        assignment.is_active = False
        await self._session.commit()

        # Audit log
        if self._audit:
            await self._audit.log_permission_revoked(
                user_id=assignment.user_id,
                permission_id=assignment.permission_id,
                revoked_by=revoked_by,
            )

        logger.info(
            "Permission revoked",
            assignment_id=str(assignment_id),
        )

        return True

    async def get_user_permissions(
        self,
        user_id: uuid.UUID,
        organization_id: uuid.UUID | None = None,
    ) -> list[PermissionAssignment]:
        """Get all active permissions for a user.

        Args:
            user_id: User ID.
            organization_id: Optional organization filter.

        Returns:
            List of permission assignments.
        """
        from sqlalchemy import select
        from datetime import datetime, timezone

        query = select(PermissionAssignment).where(
            PermissionAssignment.user_id == user_id,
            PermissionAssignment.is_active == True,
        )

        if organization_id:
            query = query.where(
                PermissionAssignment.organization_id == organization_id
            )

        result = await self._session.execute(query)
        assignments = result.scalars().all()

        # Filter out expired
        now = datetime.now(timezone.utc)
        return [
            a for a in assignments
            if a.expires_at is None or a.expires_at > now
        ]

    async def check_permission(
        self,
        user_id: uuid.UUID,
        permission_name: str,
        organization_id: uuid.UUID | None = None,
    ) -> bool:
        """Check if user has a specific permission.

        Args:
            user_id: User ID.
            permission_name: Permission name.
            organization_id: Optional organization scope.

        Returns:
            True if user has permission.
        """
        assignments = await self.get_user_permissions(user_id, organization_id)

        for assignment in assignments:
            if assignment.permission and assignment.permission.name == permission_name:
                return True

        return False
