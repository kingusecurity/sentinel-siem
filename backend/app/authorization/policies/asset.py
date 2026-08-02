"""Asset Policy for Sentinel SIEM.

Authorization policies for assets.
"""

from __future__ import annotations

from app.authorization.policies.base import BasePolicy
from app.authorization.models.resource import AuthorizationContext
from app.authorization.engine.decision import AuthorizationDecision


class AssetPolicy(BasePolicy):
    """Asset authorization policy.

    Controls access to assets based on roles and organization.

    Example:
        policy = AssetPolicy()
        decision = await policy.evaluate(context)
    """

    @property
    def name(self) -> str:
        """Get policy name."""
        return "asset:authorization"

    @property
    def resource_type(self) -> str:
        """Get resource type."""
        return "asset"

    async def evaluate(
        self,
        context: AuthorizationContext,
    ) -> AuthorizationDecision:
        """Evaluate asset access.

        Rules:
        - Admins can do anything
        - Analysts can manage assets in their organization
        - Viewers can only read assets
        """
        action = context.action
        if action is None:
            return self._not_applicable()

        # Admin override
        if "admin" in context.roles or "system:admin" in context.permissions:
            return self._allow(reason="Admin override")

        # Check permissions
        if f"asset:{action.value}" in context.permissions:
            return self._allow(reason="Permission granted")

        if "asset:manage" in context.permissions:
            return self._allow(reason="Management permission")

        # Role-based checks
        if "analyst" in context.roles:
            if action.value in ("read", "create", "update", "delete"):
                if await self.check_organization(context):
                    return self._allow(reason="Analyst in same organization")

        if "viewer" in context.roles:
            if action.value == "read":
                if await self.check_organization(context):
                    return self._allow(reason="Viewer read access")

        return self._deny(reason="Insufficient permissions for asset")
