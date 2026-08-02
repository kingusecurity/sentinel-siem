"""Role Service for Sentinel SIEM.

Manages role assignments and queries.
"""

from __future__ import annotations

import uuid
from typing import Any
from datetime import datetime, timezone

import structlog

from app.authorization.models.role_assignment import (
    RoleAssignment,
    RoleScope,
    AssignmentStatus,
)
from app.authorization.audit.authorization_audit import AuthorizationAuditLogger

logger = structlog.get_logger()


class RoleService:
    """Manages role assignments.

    Example:
        role_service = RoleService(session, audit)
        await role_service.assign_role(user_id, role_id)
    """

    def __init__(
        self,
        session: Any,
        audit_logger: AuthorizationAuditLogger | None = None,
    ) -> None:
        """Initialize role service.

        Args:
            session: Database session.
            audit_logger: Audit logger.
        """
        self._session = session
        self._audit = audit_logger

    async def assign_role(
        self,
        user_id: uuid.UUID,
        role_id: uuid.UUID,
        assigned_by: uuid.UUID | None = None,
        scope: RoleScope = RoleScope.GLOBAL,
        scope_id: uuid.UUID | None = None,
        organization_id: uuid.UUID | None = None,
        expires_at: datetime | None = None,
    ) -> RoleAssignment:
        """Assign a role to a user.

        Args:
            user_id: User ID.
            role_id: Role ID.
            assigned_by: Assigner user ID.
            scope: Assignment scope.
            scope_id: Scoped resource ID.
            organization_id: Organization scope.
            expires_at: Expiration timestamp.

        Returns:
            Created assignment.
        """
        # Check if already assigned
        existing = await self._get_existing_assignment(user_id, role_id, scope, scope_id)
        if existing and existing.is_active:
            return existing

        assignment = RoleAssignment.create(
            user_id=user_id,
            role_id=role_id,
            assigned_by=assigned_by,
            scope=scope,
            scope_id=scope_id,
            organization_id=organization_id,
            expires_at=expires_at,
        )

        self._session.add(assignment)
        await self._session.commit()

        # Audit log
        if self._audit:
            await self._audit.log_role_assigned(
                user_id=user_id,
                role_id=role_id,
                assigned_by=assigned_by,
                scope=scope.value,
            )

        logger.info(
            "Role assigned",
            user_id=str(user_id),
            role_id=str(role_id),
            scope=scope.value,
        )

        return assignment

    async def revoke_role(
        self,
        assignment_id: uuid.UUID,
        revoked_by: uuid.UUID | None = None,
    ) -> bool:
        """Revoke a role assignment.

        Args:
            assignment_id: Assignment ID.
            revoked_by: User revoking the role.

        Returns:
            True if revoked.
        """
        from sqlalchemy import select

        query = select(RoleAssignment).where(
            RoleAssignment.id == assignment_id
        )
        result = await self._session.execute(query)
        assignment = result.scalar_one_or_none()

        if assignment is None:
            return False

        assignment.deactivate()
        await self._session.commit()

        # Audit log
        if self._audit:
            await self._audit.log_role_revoked(
                user_id=assignment.user_id,
                role_id=assignment.role_id,
                revoked_by=revoked_by,
            )

        logger.info(
            "Role revoked",
            assignment_id=str(assignment_id),
        )

        return True

    async def get_user_roles(
        self,
        user_id: uuid.UUID,
        organization_id: uuid.UUID | None = None,
    ) -> list[RoleAssignment]:
        """Get all active role assignments for a user.

        Args:
            user_id: User ID.
            organization_id: Optional organization filter.

        Returns:
            List of role assignments.
        """
        from sqlalchemy import select

        query = select(RoleAssignment).where(
            RoleAssignment.user_id == user_id,
            RoleAssignment.status == AssignmentStatus.ACTIVE,
        )

        if organization_id:
            query = query.where(
                RoleAssignment.organization_id == organization_id
            )

        result = await self._session.execute(query)
        assignments = result.scalars().all()

        # Filter out expired
        now = datetime.now(timezone.utc)
        return [
            a for a in assignments
            if a.expires_at is None or a.expires_at > now
        ]

    async def check_role(
        self,
        user_id: uuid.UUID,
        role_name: str,
        organization_id: uuid.UUID | None = None,
    ) -> bool:
        """Check if user has a specific role.

        Args:
            user_id: User ID.
            role_name: Role name.
            organization_id: Optional organization scope.

        Returns:
            True if user has the role.
        """
        assignments = await self.get_user_roles(user_id, organization_id)

        for assignment in assignments:
            if assignment.role and assignment.role.name == role_name:
                return True

        return False

    async def _get_existing_assignment(
        self,
        user_id: uuid.UUID,
        role_id: uuid.UUID,
        scope: RoleScope,
        scope_id: uuid.UUID | None,
    ) -> RoleAssignment | None:
        """Get existing assignment.

        Args:
            user_id: User ID.
            role_id: Role ID.
            scope: Assignment scope.
            scope_id: Scoped resource ID.

        Returns:
            Existing assignment or None.
        """
        from sqlalchemy import select

        query = select(RoleAssignment).where(
            RoleAssignment.user_id == user_id,
            RoleAssignment.role_id == role_id,
            RoleAssignment.scope == scope,
        )

        if scope_id:
            query = query.where(RoleAssignment.scope_id == scope_id)
        else:
            query = query.where(RoleAssignment.scope_id.is_(None))

        result = await self._session.execute(query)
        return result.scalar_one_or_none()
