# Authorization Module

Production-grade Role-Based Access Control (RBAC) and Policy-Based Authorization system for Sentinel SIEM.

## Overview

The authorization module provides a comprehensive, enterprise-ready authorization system that supports:

- **Role-Based Access Control (RBAC)** - Assign roles to users with organization-scoped permissions
- **Permission-Based Authorization** - Fine-grained permission checks
- **Policy-Based Authorization** - Complex authorization rules with conditions
- **Resource-Level Authorization** - Ownership and organization-based access control

## Architecture

```
authorization/
├── models/           # Domain models (roles, permissions, policies, resources)
├── services/         # Business logic services
├── engine/           # Authorization engine (evaluator, resolver, cache)
├── policies/         # Pre-defined authorization policies
├── decorators/       # Decorator-based authorization
├── api/              # FastAPI dependencies and guards
└── audit/            # Authorization audit logging
```

## Core Concepts

### Roles

Roles are named collections of permissions that can be assigned to users:

```python
from app.authorization import Role

# System roles
role = Role(
    name="admin",
    description="Administrator role",
    permissions=["user:manage", "assessment:manage", "report:manage"],
    is_system=True,
)
```

### Permissions

Permissions are fine-grained access controls:

```python
from app.authorization import Permission

# Permission format: resource:action
permission = Permission(
    name="assessment:read",
    description="Read assessments",
    resource_type="assessment",
    action="read",
)
```

### Resources

Resources represent protected entities:

```python
from app.authorization import Resource, ResourceType, ResourceAction

resource = Resource(
    type=ResourceType.ASSESSMENT,
    id="assessment-123",
    organization_id="org-456",
    owner_id="user-789",
)

action = ResourceAction.READ
```

### Policies

Policies define authorization rules:

```python
from app.authorization.policies import AssessmentPolicy

policy = AssessmentPolicy()
decision = await policy.evaluate(context)
```

## Usage

### Service-Level Authorization

```python
from app.authorization import AuthorizationService

# Check permissions
has_permission = await authz_service.check_permission(
    user_id="user-123",
    permission="assessment:read",
)

# Check roles
has_role = await authz_service.check_role(
    user_id="user-123",
    role="admin",
    organization_id="org-456",
)

# Authorize resource access
decision = await authz_service.authorize(
    user_id="user-123",
    resource=resource,
    action=ResourceAction.READ,
)
```

### Decorator-Based Authorization

```python
from app.authorization import requires_permission, requires_role

@router.get("/assessments")
@requires_permission("assessment:read")
async def list_assessments(
    current_user: dict = Depends(get_current_user),
    authorization_service: AuthorizationService = Depends(get_authorization_service),
):
    ...

@router.delete("/assessments/{id}")
@requires_role("admin")
async def delete_assessment(
    id: str,
    current_user: dict = Depends(get_current_user),
    authorization_service: AuthorizationService = Depends(get_authorization_service),
):
    ...
```

### FastAPI Dependencies

```python
from app.authorization import require_permission, require_role

@router.get(
    "/assessments",
    dependencies=[Depends(require_permission("assessment:read"))],
)
async def list_assessments():
    ...

@router.get(
    "/admin/users",
    dependencies=[Depends(require_role("admin"))],
)
async def list_users():
    ...
```

### Guards

```python
from app.authorization import PermissionGuard, RoleGuard

# Create guards
permission_guard = PermissionGuard(authorization_service)
role_guard = RoleGuard(authorization_service)

# Check permissions
await permission_guard.require_permission(user_id, "assessment:read")

# Check roles
await role_guard.require_role(user_id, "admin")

# Require any of multiple permissions
await permission_guard.require_any_permission(
    user_id,
    ["assessment:read", "assessment:write"],
)

# Require all roles
await role_guard.require_all_roles(
    user_id,
    ["admin", "manager"],
    organization_id="org-123",
)
```

## Pre-Defined Policies

### AssessmentPolicy

Controls access to assessments:

- **Create**: Any authenticated user in the organization
- **Read**: Organization members or owners
- **Update**: Owners, managers, or admins
- **Delete**: Owners or admins
- **Export**: Managers or admins

### AssetPolicy

Controls access to assets:

- **Create**: Organization members
- **Read**: Organization members
- **Update**: Owners, managers, or admins
- **Delete**: Owners or admins

### ReportPolicy

Controls access to reports:

- **Create**: Organization members
- **Read**: Organization members
- **Update**: Owners or managers
- **Delete**: Owners or admins
- **Export**: Organization members
- **Share**: Managers or admins

### PluginPolicy

Controls plugin management:

- **Install**: Managers or admins
- **Uninstall**: Managers or admins
- **Configure**: Managers or admins
- **Enable/Disable**: Managers or admins

### AdministrationPolicy

Controls administrative operations:

- **User Management**: Admins only
- **Organization Settings**: Admins only
- **System Configuration**: Super admins only
- **Audit Logs**: Admins only

## Policy Registry

```python
from app.authorization import get_policy_registry

# Get default registry with all policies
registry = get_policy_registry()

# Get a specific policy
policy = registry.get("assessment")

# List all policies
policies = registry.list_policies()
```

## Audit Logging

```python
from app.authorization.audit import AuthorizationAudit

audit = AuthorizationAudit(session)

# Log authorization decision
await audit.log_decision(
    user_id=user_id,
    resource=resource,
    action=action,
    decision=decision,
    context={"ip_address": "192.168.1.1"},
)
```

## Caching

The authorization engine uses Redis caching for performance:

- **Permission Cache**: Caches user permissions
- **Role Cache**: Caches user roles
- **Policy Cache**: Caches policy evaluation results

Cache TTL is configurable and defaults to 5 minutes.

## Configuration

```python
# Authorization settings
AUTHORIZATION_CACHE_TTL = 300  # 5 minutes
AUTHORIZATION_CACHE_ENABLED = True
AUTHORIZATION_AUDIT_ENABLED = True
```

## Security Considerations

1. **Principle of Least Privilege**: Grant minimal required permissions
2. **Defense in Depth**: Use multiple authorization layers
3. **Audit Logging**: Track all authorization decisions
4. **Cache Invalidation**: Invalidate caches on permission changes
5. **Organization Scoping**: Isolate data by organization
