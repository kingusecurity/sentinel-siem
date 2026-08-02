"""Authorization API for Sentinel SIEM.

FastAPI dependencies for authorization.
"""

from app.authorization.api.dependencies import (
    get_authorization_service,
    get_current_user_permissions,
    get_current_user_roles,
    require_permission,
    require_role,
)
from app.authorization.api.guards import (
    AuthorizationGuard,
    PermissionGuard,
    RoleGuard,
)

__all__ = [
    "get_authorization_service",
    "get_current_user_permissions",
    "get_current_user_roles",
    "require_permission",
    "require_role",
    "AuthorizationGuard",
    "PermissionGuard",
    "RoleGuard",
]
