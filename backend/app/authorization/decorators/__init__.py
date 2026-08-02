"""Authorization Decorators for Sentinel SIEM.

Decorators for declaring authorization requirements.
"""

from app.authorization.decorators.requires_role import requires_role, RequiresRole
from app.authorization.decorators.requires_permission import requires_permission, RequiresPermission
from app.authorization.decorators.requires_policy import requires_policy, RequiresPolicy

__all__ = [
    "requires_role",
    "RequiresRole",
    "requires_permission",
    "RequiresPermission",
    "requires_policy",
    "RequiresPolicy",
]
