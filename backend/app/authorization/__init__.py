"""Authorization Module for Sentinel SIEM.

Production-grade RBAC and policy-based authorization system.
"""

__version__ = "0.5.0"

from app.authorization.engine import (
    AuthorizationDecision,
    AuthorizationEngine,
    PolicyEvaluator,
    PermissionResolver,
    PermissionCache,
)
from app.authorization.models import (
    RoleAssignment,
    RoleScope,
    AssignmentStatus,
    PermissionAssignment,
    PermissionScope,
    Policy,
    PolicyRule,
    PolicyEffect,
    PolicyCondition,
    Resource,
    ResourceType,
    ResourceAction,
)
from app.authorization.services import (
    AuthorizationService,
    PermissionService,
    PolicyService,
    RoleService,
)
from app.authorization.policies import (
    AssessmentPolicy,
    AssetPolicy,
    ReportPolicy,
    PluginPolicy,
    AdministrationPolicy,
    get_policy_registry,
)
from app.authorization.decorators import (
    RequiresRole,
    RequiresPermission,
    RequiresPolicy,
    requires_role,
    requires_permission,
    requires_policy,
)
from app.authorization.api import (
    get_authorization_service,
    get_current_user_permissions,
    get_current_user_roles,
    require_permission,
    require_role,
    AuthorizationGuard,
    PermissionGuard,
    RoleGuard,
)

__all__ = [
    # Version
    "__version__",
    # Engine
    "AuthorizationDecision",
    "AuthorizationEngine",
    "PolicyEvaluator",
    "PermissionResolver",
    "PermissionCache",
    # Models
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
    # Services
    "AuthorizationService",
    "PermissionService",
    "PolicyService",
    "RoleService",
    # Policies
    "AssessmentPolicy",
    "AssetPolicy",
    "ReportPolicy",
    "PluginPolicy",
    "AdministrationPolicy",
    "get_policy_registry",
    # Decorators
    "RequiresRole",
    "RequiresPermission",
    "RequiresPolicy",
    "requires_role",
    "requires_permission",
    "requires_policy",
    # API Dependencies
    "get_authorization_service",
    "get_current_user_permissions",
    "get_current_user_roles",
    "require_permission",
    "require_role",
    "AuthorizationGuard",
    "PermissionGuard",
    "RoleGuard",
]
