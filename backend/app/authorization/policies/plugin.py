"""Plugin Policy for Sentinel SIEM.

Authorization policies for plugins.
"""

from __future__ import annotations

from app.authorization.policies.base import BasePolicy
from app.authorization.models.resource import AuthorizationContext
from app.authorization.engine.decision import AuthorizationDecision


class PluginPolicy(BasePolicy):
    """Plugin authorization policy.

    Controls access to plugins based on roles and license.

    Example:
        policy = PluginPolicy()
        decision = await policy.evaluate(context)
    """

    @property
    def name(self) -> str:
        """Get policy name."""
        return "plugin:authorization"

    @property
    def resource_type(self) -> str:
        """Get resource type."""
        return "plugin"

    async def evaluate(
        self,
        context: AuthorizationContext,
    ) -> AuthorizationDecision:
        """Evaluate plugin access.

        Rules:
        - Admins can do anything
        - Plugin management requires admin or plugin:manage permission
        - Install/uninstall requires enterprise license
        - Read access for users with plugin:read permission
        """
        action = context.action
        if action is None:
            return self._not_applicable()

        # Admin override
        if "admin" in context.roles or "system:admin" in context.permissions:
            return self._allow(reason="Admin override")

        # Check permissions
        if f"plugin:{action.value}" in context.permissions:
            # Check license for install/uninstall
            if action.value in ("install", "uninstall"):
                if context.license_level not in ("enterprise", "msp"):
                    return self._deny(reason="Enterprise license required for plugin management")
            return self._allow(reason="Permission granted")

        if "plugin:manage" in context.permissions:
            return self._allow(reason="Management permission")

        # Role-based checks
        if "admin" in context.roles:
            return self._allow(reason="Admin role")

        # Read access
        if action.value == "read":
            if "viewer" in context.roles or "analyst" in context.roles:
                return self._allow(reason="Read access for role")

        return self._deny(reason="Insufficient permissions for plugin")
