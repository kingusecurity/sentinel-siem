"""Requires Permission Decorator for Sentinel SIEM.

Decorator for permission-based authorization.
"""

from __future__ import annotations

import functools
from typing import Any, Callable, TypeVar

import structlog

logger = structlog.get_logger()

F = TypeVar("F", bound=Callable[..., Any])


class RequiresPermission:
    """Decorator class for requiring specific permissions.

    Can be used as a decorator or FastAPI dependency.

    Example:
        @requires_permission("assessment:create")
        async def create_assessment():
            ...

        # Multiple permissions
        @requires_permission("assessment:read", "assessment:create", require_all=False)
        async def assessment_endpoint():
            ...

        # As FastAPI dependency
        @router.get("/assessments", dependencies=[Depends(RequiresPermission("assessment:read"))])
        async def list_assessments():
            ...
    """

    def __init__(
        self,
        *permissions: str,
        require_all: bool = True,
    ) -> None:
        """Initialize permission requirement.

        Args:
            *permissions: Required permission strings (e.g., "assessment:read").
            require_all: If True, require all permissions. If False, require any.
        """
        self.permissions = permissions
        self.require_all = require_all

    def __call__(self, func: F) -> F:
        """Use as decorator.

        Args:
            func: Function to decorate.

        Returns:
            Decorated function.
        """

        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            # Get authorization service from kwargs
            authz_service = kwargs.get("authorization_service")
            user = kwargs.get("current_user")

            if authz_service is None or user is None:
                logger.warning("Missing authorization context")
                raise PermissionError("Authorization context not available")

            user_id = user.get("id") if isinstance(user, dict) else user.id

            # Check permissions
            has_permission = False
            for permission in self.permissions:
                if await authz_service.check_permission(user_id, permission):
                    has_permission = True
                    if not self.require_all:
                        break
                elif self.require_all:
                    has_permission = False
                    break

            if not has_permission:
                logger.warning(
                    "Permission requirement not met",
                    user_id=str(user_id),
                    required_permissions=self.permissions,
                    require_all=self.require_all,
                )
                raise PermissionError(
                    f"Required permission: {' or '.join(self.permissions) if not self.require_all else ' and '.join(self.permissions)}"
                )

            return await func(*args, **kwargs)

        return wrapper  # type: ignore

    async def __call__(
        self,
        func: Callable[..., Any] | None = None,
        **kwargs: Any,
    ) -> Any:
        """FastAPI dependency callable.

        Args:
            func: Optional function being decorated.
            **kwargs: Dependencies.

        Returns:
            Result or dependency.
        """
        current_user = kwargs.get("current_user")
        authorization_service = kwargs.get("authorization_service")

        if current_user is None:
            raise PermissionError("Authentication required")

        user_id = current_user.get("id") if isinstance(current_user, dict) else current_user.id

        # Check permissions
        has_permission = False
        for permission in self.permissions:
            if await authorization_service.check_permission(user_id, permission):
                has_permission = True
                if not self.require_all:
                    break
            elif self.require_all:
                has_permission = False
                break

        if not has_permission:
            raise PermissionError(
                f"Required permission: {' or '.join(self.permissions) if not self.require_all else ' and '.join(self.permissions)}"
            )


def requires_permission(
    *permissions: str,
    require_all: bool = True,
) -> RequiresPermission:
    """Create a permission requirement decorator.

    Args:
        *permissions: Required permission strings.
        require_all: Require all permissions if True.

    Returns:
        Permission requirement decorator.
    """
    return RequiresPermission(*permissions, require_all=require_all)
