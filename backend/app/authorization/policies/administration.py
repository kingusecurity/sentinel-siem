"""Administration Policy for Sentinel SIEM.

Authorization policies for system administration.
"""

from __future__ import annotations

from app.authorization.policies.base import BasePolicy
from app.authorization.models.resource import AuthorizationContext
from app.authorization.engine.decision import AuthorizationDecision


class AdministrationPolicy(BasePolicy):
    """Administration authorization policy.

    Controls access to system administration functions.

    Example:
        policy = AdministrationPolicy()
        decision = await policy.evaluate(context)
    """

    @property
    def name(self) -> str:
        """Get policy name."""
        return "administration:authorization"

    @property
    def resource_type(self) -> str:
        """Get resource type."""
        return "*"

    async def evaluate(
        self,
        context: AuthorizationContext,
    ) -> AuthorizationDecision:
        """Evaluate administration access.

        Rules:
        - Only admins can access system functions
        - User management requires admin or user:manage permission
        - Role management requires admin or role:manage permission
        - Audit logs require admin or system:audit permission
        """
        action = context.action
        if action is None:
            return self._not_applicable()

        resource_type = context.resource.type.value if context.resource else ""

        # System-level resources require admin
        if resource_type in ("system", "organization"):
            if "admin" in context.roles or "system:admin" in context.permissions:
                return self._allow(reason="Admin access")

        # User management
        if resource_type == "user":
            if "admin" in context.roles or "user:manage" in context.permissions:
                return self._allow(reason="User management permission")

            # Users can read/update themselves
            if action.value in ("read", "update"):
                if context.resource.id == context.user_id:
                    return self._allow(reason="Self-access")

        # Role management
        if resource_type == "role":
            if "admin" in context.roles or "role:manage" in context.permissions:
                return self._allow(reason="Role management permission")

        # Audit access
        if resource_type == "audit" or action.value == "audit":
            if "admin" in context.roles or "system:audit" in context.permissions:
                return self._allow(reason="Audit access permission")

        # Check general permissions
        if f"{resource_type}:{action.value}" in context.permissions:
            return self._allow(reason="Permission granted")

        return self._deny(reason="Insufficient permissions for administration")
