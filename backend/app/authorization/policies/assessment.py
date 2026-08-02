"""Assessment Policy for Sentinel SIEM.

Authorization policies for assessments.
"""

from __future__ import annotations

from app.authorization.policies.base import BasePolicy
from app.authorization.models.resource import AuthorizationContext
from app.authorization.engine.decision import AuthorizationDecision


class AssessmentPolicy(BasePolicy):
    """Assessment authorization policy.

    Controls access to assessments based on roles, ownership, and organization.

    Example:
        policy = AssessmentPolicy()
        decision = await policy.evaluate(context)
    """

    @property
    def name(self) -> str:
        """Get policy name."""
        return "assessment:authorization"

    @property
    def resource_type(self) -> str:
        """Get resource type."""
        return "assessment"

    async def evaluate(
        self,
        context: AuthorizationContext,
    ) -> AuthorizationDecision:
        """Evaluate assessment access.

        Rules:
        - Admins can do anything
        - Analysts can read/update assessments in their organization
        - Viewers can only read assessments
        - Owners can manage their own assessments
        """
        action = context.action
        if action is None:
            return self._not_applicable()

        # Admin override
        if "admin" in context.roles or "system:admin" in context.permissions:
            return self._allow(reason="Admin override")

        # Check permissions
        if f"assessment:{action.value}" in context.permissions:
            return self._allow(reason="Permission granted")

        if "assessment:manage" in context.permissions:
            return self._allow(reason="Management permission")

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

        return self._deny(reason="Insufficient permissions for assessment")
