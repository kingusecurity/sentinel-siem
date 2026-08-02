"""Authorization Dependencies for Sentinel SIEM.

FastAPI dependencies for authorization.
"""

from __future__ import annotations

from typing import Any, Callable

from fastapi import Depends, Request, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials

from app.authorization.services.authorization_service import AuthorizationService
from app.authorization.models.resource import Resource, ResourceAction


async def get_authorization_service(
    request: Request,
) -> AuthorizationService:
    """Get authorization service from request state.

    Args:
        request: FastAPI request.

    Returns:
        Authorization service.

    Raises:
        HTTPException: If service not available.
    """
    authz_service = getattr(request.app.state, "authorization_service", None)
    if authz_service is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Authorization service not available",
        )
    return authz_service


async def get_current_user_permissions(
    request: Request,
    authorization_service: AuthorizationService = Depends(get_authorization_service),
) -> list[str]:
    """Get current user's permissions.

    Args:
        request: FastAPI request.
        authorization_service: Authorization service.

    Returns:
        List of permissions.
    """
    user = getattr(request.state, "user", None)
    if user is None:
        return []

    user_id = user.get("id") if isinstance(user, dict) else user.id
    organization_id = getattr(request.state, "organization_id", None)

    return await authorization_service.get_user_permissions(user_id, organization_id)


async def get_current_user_roles(
    request: Request,
    authorization_service: AuthorizationService = Depends(get_authorization_service),
) -> list[str]:
    """Get current user's roles.

    Args:
        request: FastAPI request.
        authorization_service: Authorization service.

    Returns:
        List of roles.
    """
    user = getattr(request.state, "user", None)
    if user is None:
        return []

    user_id = user.get("id") if isinstance(user, dict) else user.id
    organization_id = getattr(request.state, "organization_id", None)

    return await authorization_service.get_user_roles(user_id, organization_id)


def require_permission(
    permission: str,
    resource_type: str | None = None,
) -> Callable[..., Any]:
    """Create a permission requirement dependency.

    Args:
        permission: Required permission (e.g., "assessment:read").
        resource_type: Optional resource type.

    Returns:
        Dependency function.
    """

    async def dependency(
        request: Request,
        authorization_service: AuthorizationService = Depends(get_authorization_service),
    ) -> bool:
        user = getattr(request.state, "user", None)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
            )

        user_id = user.get("id") if isinstance(user, dict) else user.id
        organization_id = getattr(request.state, "organization_id", None)

        # Build resource if type provided
        resource = None
        if resource_type:
            resource = Resource(type=resource_type, organization_id=organization_id)

        has_permission = await authorization_service.check_permission(
            user_id=user_id,
            permission=permission,
            resource=resource,
        )

        if not has_permission:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission required: {permission}",
            )

        return True

    return dependency


def require_role(
    *roles: str,
    require_all: bool = False,
) -> Callable[..., Any]:
    """Create a role requirement dependency.

    Args:
        *roles: Required role names.
        require_all: Require all roles if True.

    Returns:
        Dependency function.
    """

    async def dependency(
        request: Request,
        authorization_service: AuthorizationService = Depends(get_authorization_service),
    ) -> bool:
        user = getattr(request.state, "user", None)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
            )

        user_id = user.get("id") if isinstance(user, dict) else user.id
        organization_id = getattr(request.state, "organization_id", None)

        has_role = False
        for role in roles:
            if await authorization_service.check_role(user_id, role, organization_id):
                has_role = True
                if not require_all:
                    break
            elif require_all:
                has_role = False
                break

        if not has_role:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Required role: {' or '.join(roles) if not require_all else ' and '.join(roles)}",
            )

        return True

    return dependency
