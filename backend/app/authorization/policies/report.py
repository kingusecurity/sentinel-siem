"""Report Policy for Sentinel SIEM.

Authorization policies for reports.
"""

from __future__ import annotations

from app.authorization.policies.base import BasePolicy
from app.authorization.models.resource import AuthorizationContext
from app.authorization.engine.decision import AuthorizationDecision


class ReportPolicy(BasePolicy):
    """Report authorization policy.

    Controls access to reports based on roles and organization.

    Example:
        policy = ReportPolicy()
        decision = await policy.evaluate(context)
    """

    @property
    def name(self) -> str:
        """Get policy name."""
        return "report:authorization"

    @property
    def resource_type(self) -> str:
        """Get resource type."""
        return "report"

    async def evaluate(
        self,
        context: AuthorizationContext,
    ) -> AuthorizationDecision:
        """Evaluate report access.

        Rules:
        - Admins can do anything
        - Analysts can create/read reports
        - Report publishers can publish reports
        - Viewers can only read published reports
        """
        action = context.action
        if action is None:
            return self._not_applicable()

        # Admin override
        if "admin" in context.roles or "system:admin" in context.permissions:
            return self._allow(reason="Admin override")

        # Check permissions
        if f"report:{action.value}" in context.permissions:
            return self._allow(reason="Permission granted")

        if "report:manage" in context.permissions:
            return self._allow(reason="Management permission")

        # Publish requires special permission
        if action.value == "publish":
            if "report:publish" in context.permissions:
                return self._allow(reason="Publish permission")
            return self._deny(reason="Publish permission required")

        # Role-based checks
        if "analyst" in context.roles:
            if action.value in ("read", "create", "update"):
                if await self.check_organization(context):
                    return self._allow(reason="Analyst in same organization")

        if "viewer" in context.roles:
            if action.value == "read":
                if await self.check_organization(context):
                    return self._allow(reason="Viewer read access")

        # Owner checks
        if action.value in ("update", "delete"):
            if await self.check_owner(context):
                return self._allow(reason="Owner access")

        return self._deny(reason="Insufficient permissions for report")
