"""Authorization Models for Sentinel SIEM.

Domain models for RBAC and authorization.
"""

from app.authorization.models.role_assignment import (
    RoleAssignment,
    RoleScope,
    AssignmentStatus,
)
from app.authorization.models.permission_assignment import (
    PermissionAssignment,
    PermissionScope,
)
from app.authorization.models.policy import (
    Policy,
    PolicyRule,
    PolicyEffect,
    PolicyCondition,
)
from app.authorization.models.resource import (
    Resource,
    ResourceType,
    ResourceAction,
)

__all__ = [
    "RoleAssignment",
    "RoleScope",
    "AssignmentStatus",
    "PermissionAssignment",
    "PermissionScope",
    "Policy",
    "PolicyRule",
    "PolicyEffect",
    "PolicyCondition",
    "Resource",
    "ResourceType",
    "ResourceAction",
]
