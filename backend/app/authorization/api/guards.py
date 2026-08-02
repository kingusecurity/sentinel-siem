"""Authorization Guards for Sentinel SIEM.

Guard classes for authorization.
"""

from __future__ import annotations

from typing import Any

from fastapi import Request, HTTPException, status

from app.authorization.services.authorization_service import AuthorizationService
from app.authorization.models.resource import Resource, ResourceAction
from app.authorization.engine.decision import AuthorizationDecision


class AuthorizationGuard:
    """Base authorization guard.

    Provides common authorization functionality.

    Example:
        guard = AuthorizationGuard(authz_service)
        await guard.check_permission(user_id, "assessment:read")
    """

    def __init__(self, authorization_service: AuthorizationService) -> None:
        """Initialize guard.

        Args:
            authorization_service: Authorization service.
        """
        self._authz = authorization_service

    async def check_permission(
        self,
        user_id: str,
        permission: str,
        resource: Resource | None = None,
        raise_on_fail: bool = True,
    ) -> bool:
        """Check if user has permission.

        Args:
            user_id: User ID.
            permission: Permission string.
            resource: Optional resource.
            raise_on_fail: Raise exception on failure.

        Returns:
            True if permitted.

        Raises:
            HTTPException: If not permitted and raise_on_fail is True.
        """
        has_permission = await self._authz.check_permission(user_id, permission, resource)

        if not has_permission and raise_on_fail:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: {permission}",
            )

        return has_permission

    async def check_role(
        self,
        user_id: str,
        role: str,
        organization_id: str | None = None,
        raise_on_fail: bool = True,
    ) -> bool:
        """Check if user has role.

        Args:
            user_id: User ID.
            role: Role name.
            organization_id: Optional organization scope.
            raise_on_fail: Raise exception on failure.

        Returns:
            True if has role.

        Raises:
            HTTPException: If not has role and raise_on_fail is True.
        """
        has_role = await self._authz.check_role(user_id, role, organization_id)

        if not has_role and raise_on_fail:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role required: {role}",
            )

        return has_role

    async def authorize(
        self,
        user_id: str,
        resource: Resource,
        action: ResourceAction,
        raise_on_fail: bool = True,
    ) -> AuthorizationDecision:
        """Authorize access to resource.

        Args:
            user_id: User ID.
            resource: Target resource.
            action: Requested action.
            raise_on_fail: Raise exception on failure.

        Returns:
            Authorization decision.

        Raises:
            HTTPException: If denied and raise_on_fail is True.
        """
        decision = await self._authz.authorize(user_id, resource, action)

        if not decision.is_allowed and raise_on_fail:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=decision.reason,
            )

        return decision


class PermissionGuard(AuthorizationGuard):
    """Permission-based guard.

    Example:
        guard = PermissionGuard(authz_service)
        await guard.require_permission(user_id, "assessment:read")
    """

    async def require_permission(
        self,
        user_id: str,
        permission: str,
        resource: Resource | None = None,
    ) -> bool:
        """Require permission or raise.

        Args:
            user_id: User ID.
            permission: Permission string.
            resource: Optional resource.

        Returns:
            True if permitted.

        Raises:
            HTTPException: If not permitted.
        """
        return await self.check_permission(user_id, permission, resource, raise_on_fail=True)

    async def require_any_permission(
        self,
        user_id: str,
        permissions: list[str],
        resource: Resource | None = None,
    ) -> bool:
        """Require any of the permissions.

        Args:
            user_id: User ID.
            permissions: List of permission strings.
            resource: Optional resource.

        Returns:
            True if has any permission.

        Raises:
            HTTPException: If no permissions.
        """
        for permission in permissions:
            if await self._authz.check_permission(user_id, permission, resource):
                return True

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Required permission: {' or '.join(permissions)}",
        )

    async def require_all_permissions(
        self,
        user_id: str,
        permissions: list[str],
        resource: Resource | None = None,
    ) -> bool:
        """Require all permissions.

        Args:
            user_id: User ID.
            permissions: List of permission strings.
            resource: Optional resource.

        Returns:
            True if has all permissions.

        Raises:
            HTTPException: If missing any permission.
        """
        for permission in permissions:
            if not await self._authz.check_permission(user_id, permission, resource):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Permission required: {permission}",
                )

        return True


class RoleGuard(AuthorizationGuard):
    """Role-based guard.

    Example:
        guard = RoleGuard(authz_service)
        await guard.require_role(user_id, "admin")
    """

    async def require_role(
        self,
        user_id: str,
        role: str,
        organization_id: str | None = None,
    ) -> bool:
        """Require role or raise.

        Args:
            user_id: User ID.
            role: Role name.
            organization_id: Optional organization scope.

        Returns:
            True if has role.

        Raises:
            HTTPException: If not has role.
        """
        return await self.check_role(user_id, role, organization_id, raise_on_fail=True)

    async def require_any_role(
        self,
        user_id: str,
        roles: list[str],
        organization_id: str | None = None,
    ) -> bool:
        """Require any of the roles.

        Args:
            user_id: User ID.
            roles: List of role names.
            organization_id: Optional organization scope.

        Returns:
            True if has any role.

        Raises:
            HTTPException: If no roles.
        """
        for role in roles:
            if await self._authz.check_role(user_id, role, organization_id):
                return True

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Required role: {' or '.join(roles)}",
        )

    async def require_all_roles(
        self,
        user_id: str,
        roles: list[str],
        organization_id: str | None = None,
    ) -> bool:
        """Require all roles.

        Args:
            user_id: User ID.
            roles: List of role names.
            organization_id: Optional organization scope.

        Returns:
            True if has all roles.

        Raises:
            HTTPException: If missing any role.
        """
        for role in roles:
            if not await self._authz.check_role(user_id, role, organization_id):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Role required: {role}",
                )

        return True
