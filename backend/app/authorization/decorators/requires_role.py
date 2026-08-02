"""Requires Role Decorator for Sentinel SIEM.

Decorator for role-based authorization.
"""

from __future__ import annotations

import functools
from typing import Any, Callable, TypeVar

import structlog

logger = structlog.get_logger()

F = TypeVar("F", bound=Callable[..., Any])


class RequiresRole:
    """Decorator class for requiring specific roles.

    Can be used as a decorator or FastAPI dependency.

    Example:
        @requires_role("admin")
        async def admin_only_endpoint():
            ...

        # Or as FastAPI dependency
        @router.get("/admin", dependencies=[Depends(RequiresRole("admin"))])
        async def admin_endpoint():
            ...
    """

    def __init__(
        self,
        *roles: str,
        require_all: bool = False,
        organization_scoped: bool = True,
    ) -> None:
        """Initialize role requirement.

        Args:
            *roles: Required role names.
            require_all: If True, require all roles. If False, require any.
            organization_scoped: Check organization-scoped roles.
        """
        self.roles = roles
        self.require_all = require_all
        self.organization_scoped = organization_scoped

    def __call__(self, func: F) -> F:
        """Use as decorator.

        Args:
            func: Function to decorate.

        Returns:
            Decorated function.
        """

        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            # Get authorization service from kwargs or args
            authz_service = kwargs.get("authorization_service")
            user = kwargs.get("current_user")
            organization_id = kwargs.get("organization_id")

            if authz_service is None or user is None:
                logger.warning("Missing authorization context")
                raise PermissionError("Authorization context not available")

            user_id = user.get("id") if isinstance(user, dict) else user.id

            # Check roles
            has_role = False
            for role in self.roles:
                if await authz_service.check_role(user_id, role, organization_id):
                    has_role = True
                    if not self.require_all:
                        break
                elif self.require_all:
                    has_role = False
                    break

            if not has_role:
                logger.warning(
                    "Role requirement not met",
                    user_id=str(user_id),
                    required_roles=self.roles,
                    require_all=self.require_all,
                )
                raise PermissionError(
                    f"Required role: {' or '.join(self.roles) if not self.require_all else ' and '.join(self.roles)}"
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
        from fastapi import Request
        from fastapi.security import HTTPAuthorizationCredentials

        # When used as Depends(), kwargs contains the dependencies
        request = kwargs.get("request")
        credentials = kwargs.get("credentials")
        current_user = kwargs.get("current_user")
        authorization_service = kwargs.get("authorization_service")

        if current_user is None:
            raise PermissionError("Authentication required")

        user_id = current_user.get("id") if isinstance(current_user, dict) else current_user.id
        organization_id = kwargs.get("organization_id")

        # Check roles
        has_role = False
        for role in self.roles:
            if await authorization_service.check_role(user_id, role, organization_id):
                has_role = True
                if not self.require_all:
                    break
            elif self.require_all:
                has_role = False
                break

        if not has_role:
            raise PermissionError(
                f"Required role: {' or '.join(self.roles) if not self.require_all else ' and '.join(self.roles)}"
            )


def requires_role(
    *roles: str,
    require_all: bool = False,
) -> RequiresRole:
    """Create a role requirement decorator.

    Args:
        *roles: Required role names.
        require_all: Require all roles if True.

    Returns:
        Role requirement decorator.
    """
    return RequiresRole(*roles, require_all=require_all)
