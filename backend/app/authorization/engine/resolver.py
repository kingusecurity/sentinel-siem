"""Permission Resolver for Sentinel SIEM.

Resolves user permissions from roles and assignments.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog

from app.authorization.models.resource import AuthorizationContext

logger = structlog.get_logger()


class PermissionResolver:
    """Resolves user permissions.

    Gathers permissions from roles, direct assignments, and policies.

    Example:
        resolver = PermissionResolver(session, cache)
        permissions = await resolver.resolve_all_permissions(user_id)
    """

    def __init__(
        self,
        session: Any = None,
        cache: Any = None,
    ) -> None:
        """Initialize permission resolver.

        Args:
            session: Database session.
            cache: Permission cache.
        """
        self._session = session
        self._cache = cache

    async def resolve_permissions(
        self,
        context: AuthorizationContext,
    ) -> list[str]:
        """Resolve all permissions for authorization context.

        Args:
            context: Authorization context.

        Returns:
            List of permission strings.
        """
        # Check cache
        if self._cache:
            cached = await self._cache.get_permissions(context.user_id, context.organization_id)
            if cached is not None:
                return cached

        # Gather permissions from various sources
        permissions = set()

        # 1. Get permissions from roles
        role_permissions = await self._get_role_permissions(context)
        permissions.update(role_permissions)

        # 2. Get direct permission assignments
        direct_permissions = await self._get_direct_permissions(context)
        permissions.update(direct_permissions)

        # 3. Get system permissions based on license
        system_permissions = await self._get_system_permissions(context)
        permissions.update(system_permissions)

        result = list(permissions)

        # Cache result
        if self._cache:
            await self._cache.set_permissions(context.user_id, result, context.organization_id)

        return result

    async def resolve_roles(
        self,
        user_id: str,
        organization_id: str | None = None,
    ) -> list[str]:
        """Resolve user roles.

        Args:
            user_id: User ID.
            organization_id: Optional organization scope.

        Returns:
            List of role names.
        """
        # Check cache
        if self._cache:
            cached = await self._cache.get_roles(user_id, organization_id)
            if cached is not None:
                return cached

        # Query database
        roles = await self._query_user_roles(user_id, organization_id)

        # Cache result
        if self._cache:
            await self._cache.set_roles(user_id, roles, organization_id)

        return roles

    async def resolve_all_permissions(
        self,
        user_id: str,
        organization_id: str | None = None,
    ) -> list[str]:
        """Resolve all permissions for a user.

        Args:
            user_id: User ID.
            organization_id: Optional organization scope.

        Returns:
            List of permission strings.
        """
        context = AuthorizationContext(
            user_id=user_id,
            organization_id=organization_id,
        )
        return await self.resolve_permissions(context)

    async def _get_role_permissions(self, context: AuthorizationContext) -> list[str]:
        """Get permissions from user's roles.

        Args:
            context: Authorization context.

        Returns:
            List of permissions.
        """
        permissions = []

        for role_name in context.roles:
            role_perms = await self._query_role_permissions(role_name)
            permissions.extend(role_perms)

        return permissions

    async def _get_direct_permissions(self, context: AuthorizationContext) -> list[str]:
        """Get directly assigned permissions.

        Args:
            context: Authorization context.

        Returns:
            List of permissions.
        """
        return await self._query_direct_permissions(
            context.user_id,
            context.organization_id,
        )

    async def _get_system_permissions(self, context: AuthorizationContext) -> list[str]:
        """Get system-level permissions based on license.

        Args:
            context: Authorization context.

        Returns:
            List of permissions.
        """
        # License-based permissions
        license_permissions = {
            "free": ["assessment:read", "asset:read", "report:read"],
            "professional": [
                "assessment:*",
                "asset:*",
                "report:*",
                "finding:*",
            ],
            "enterprise": [
                "assessment:*",
                "asset:*",
                "report:*",
                "finding:*",
                "plugin:*",
                "user:*",
                "organization:*",
            ],
            "msp": [
                "assessment:*",
                "asset:*",
                "report:*",
                "finding:*",
                "plugin:*",
                "user:*",
                "organization:*",
                "system:*",
            ],
        }

        return license_permissions.get(context.license_level, [])

    async def _query_user_roles(
        self,
        user_id: str,
        organization_id: str | None,
    ) -> list[str]:
        """Query user roles from database.

        Args:
            user_id: User ID.
            organization_id: Organization ID.

        Returns:
            List of role names.
        """
        if self._session is None:
            return []

        from sqlalchemy import select
        from app.authorization.models.role_assignment import RoleAssignment
        from app.identity.models.role import Role

        query = (
            select(Role.name)
            .join(RoleAssignment, RoleAssignment.role_id == Role.id)
            .where(RoleAssignment.user_id == user_id)
        )

        if organization_id:
            query = query.where(RoleAssignment.organization_id == organization_id)

        result = await self._session.execute(query)
        return [row[0] for row in result.all()]

    async def _query_role_permissions(self, role_name: str) -> list[str]:
        """Query permissions for a role.

        Args:
            role_name: Role name.

        Returns:
            List of permissions.
        """
        if self._session is None:
            return []

        from sqlalchemy import select
        from app.identity.models.role import Role, RolePermission
        from app.identity.models.permission import Permission

        query = (
            select(Permission.name)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .join(Role, Role.id == RolePermission.role_id)
            .where(Role.name == role_name)
        )

        result = await self._session.execute(query)
        return [row[0] for row in result.all()]

    async def _query_direct_permissions(
        self,
        user_id: str,
        organization_id: str | None,
    ) -> list[str]:
        """Query direct permission assignments.

        Args:
            user_id: User ID.
            organization_id: Organization ID.

        Returns:
            List of permissions.
        """
        if self._session is None:
            return []

        from sqlalchemy import select
        from app.authorization.models.permission_assignment import PermissionAssignment
        from app.identity.models.permission import Permission

        query = (
            select(Permission.name)
            .join(PermissionAssignment, PermissionAssignment.permission_id == Permission.id)
            .where(
                PermissionAssignment.user_id == user_id,
                PermissionAssignment.is_active == True,
            )
        )

        if organization_id:
            query = query.where(PermissionAssignment.organization_id == organization_id)

        result = await self._session.execute(query)
        return [row[0] for row in result.all()]
