"""Policy Evaluator for Sentinel SIEM.

Evaluates authorization policies.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.authorization.engine.decision import AuthorizationDecision, Decision
from app.authorization.models.resource import AuthorizationContext
from app.authorization.models.policy import Policy, PolicyEffect

logger = structlog.get_logger()


class PolicyEvaluator:
    """Evaluates authorization policies.

    Example:
        evaluator = PolicyEvaluator(session)
        decision = await evaluator.evaluate(context, permissions)
    """

    def __init__(
        self,
        session: Any = None,
        custom_policies: dict[str, Any] | None = None,
    ) -> None:
        """Initialize policy evaluator.

        Args:
            session: Database session.
            custom_policies: Custom policy evaluators.
        """
        self._session = session
        self._custom_policies = custom_policies or {}

    async def evaluate(
        self,
        context: AuthorizationContext,
        permissions: list[str],
    ) -> AuthorizationDecision:
        """Evaluate authorization for a context.

        Args:
            context: Authorization context.
            permissions: User permissions.

        Returns:
            Authorization decision.
        """
        # 1. Check explicit deny permissions (deny always wins)
        if self._check_deny_permissions(context, permissions):
            return AuthorizationDecision.deny(
                reason="Explicit deny permission found",
            )

        # 2. Check allow permissions
        if self._check_allow_permissions(context, permissions):
            return AuthorizationDecision.allow(
                reason="Permission granted",
            )

        # 3. Evaluate policies from database
        if context.resource and context.action:
            policy_decision = await self._evaluate_policies(context)
            if policy_decision.decision != Decision.NOT_APPLICABLE:
                return policy_decision

        # 4. Evaluate custom policies
        custom_decision = await self._evaluate_custom_policies(context)
        if custom_decision.decision != Decision.NOT_APPLICABLE:
            return custom_decision

        # 5. Default deny
        return AuthorizationDecision.deny(
            reason="No matching permission or policy",
        )

    async def evaluate_policies(
        self,
        policies: list[Policy],
        context: AuthorizationContext,
    ) -> AuthorizationDecision:
        """Evaluate a list of policies.

        Args:
            policies: Policies to evaluate.
            context: Authorization context.

        Returns:
            Authorization decision.
        """
        # Sort by priority (higher first)
        sorted_policies = sorted(policies, key=lambda p: p.priority, reverse=True)

        for policy in sorted_policies:
            if not policy.is_valid:
                continue

            if policy.matches_resource(
                context.resource.type.value if context.resource else "",
                context.action.value if context.action else "",
            ):
                # Evaluate policy rules
                if await self._evaluate_policy_rules(policy, context):
                    if policy.effect == PolicyEffect.DENY:
                        return AuthorizationDecision.deny(
                            reason=f"Denied by policy: {policy.name}",
                            policy_id=str(policy.id),
                        )
                    else:
                        return AuthorizationDecision.allow(
                            reason=f"Allowed by policy: {policy.name}",
                            policy_id=str(policy.id),
                        )

        return AuthorizationDecision.not_applicable()

    def _check_allow_permissions(
        self,
        context: AuthorizationContext,
        permissions: list[str],
    ) -> bool:
        """Check if any permission allows access.

        Args:
            context: Authorization context.
            permissions: User permissions.

        Returns:
            True if allowed.
        """
        if not context.resource or not context.action:
            return False

        resource_type = context.resource.type.value
        action = context.action.value

        for permission in permissions:
            # Check wildcard permission
            if permission == f"{resource_type}:*":
                return True

            # Check specific permission
            if permission == f"{resource_type}:{action}":
                return True

            # Check management permission
            if permission == f"{resource_type}:manage":
                return True

        return False

    def _check_deny_permissions(
        self,
        context: AuthorizationContext,
        permissions: list[str],
    ) -> bool:
        """Check if any permission explicitly denies access.

        Args:
            context: Authorization context.
            permissions: User permissions.

        Returns:
            True if denied.
        """
        # Deny permissions are prefixed with "deny:"
        if not context.resource or not context.action:
            return False

        resource_type = context.resource.type.value
        action = context.action.value

        for permission in permissions:
            if permission.startswith("deny:"):
                deny_perm = permission[5:]  # Remove "deny:" prefix
                if deny_perm == f"{resource_type}:{action}":
                    return True
                if deny_perm == f"{resource_type}:*":
                    return True

        return False

    async def _evaluate_policies(
        self,
        context: AuthorizationContext,
    ) -> AuthorizationDecision:
        """Evaluate database policies.

        Args:
            context: Authorization context.

        Returns:
            Authorization decision.
        """
        if self._session is None or not context.resource:
            return AuthorizationDecision.not_applicable()

        from sqlalchemy import select
        from app.authorization.models.policy import Policy

        query = select(Policy).where(Policy.is_active == True)
        result = await self._session.execute(query)
        policies = result.scalars().all()

        return await self.evaluate_policies(policies, context)

    async def _evaluate_policy_rules(
        self,
        policy: Policy,
        context: AuthorizationContext,
    ) -> bool:
        """Evaluate policy rules.

        Args:
            policy: Policy to evaluate.
            context: Authorization context.

        Returns:
            True if rules match.
        """
        if not policy.rules:
            return True

        context_dict = context.to_dict()
        results = []

        for rule in policy.rules:
            if not rule.is_active:
                continue

            if rule.rule_type == "AND":
                result = self._evaluate_rule(rule, context_dict)
                results.append(result)
            elif rule.rule_type == "OR":
                result = self._evaluate_rule(rule, context_dict)
                if result:
                    return True
            elif rule.rule_type == "NOT":
                result = self._evaluate_rule(rule, context_dict)
                if result:
                    return False

        # For AND logic, all results must be True
        return all(results) if results else True

    def _evaluate_rule(self, rule: Any, context: dict[str, Any]) -> bool:
        """Evaluate a single rule.

        Args:
            rule: Rule to evaluate.
            context: Evaluation context.

        Returns:
            True if rule matches.
        """
        if not rule.field or not rule.operator:
            return False

        actual = context.get(rule.field)
        expected = rule.value

        if rule.operator == "eq":
            return actual == expected
        elif rule.operator == "neq":
            return actual != expected
        elif rule.operator == "in":
            return actual in expected if isinstance(expected, list) else False
        elif rule.operator == "not_in":
            return actual not in expected if isinstance(expected, list) else True
        elif rule.operator == "contains":
            return expected in actual if isinstance(actual, (str, list)) else False
        elif rule.operator == "gt":
            return actual > expected
        elif rule.operator == "gte":
            return actual >= expected
        elif rule.operator == "lt":
            return actual < expected
        elif rule.operator == "lte":
            return actual <= expected

        return False

    async def _evaluate_custom_policies(
        self,
        context: AuthorizationContext,
    ) -> AuthorizationDecision:
        """Evaluate custom policy handlers.

        Args:
            context: Authorization context.

        Returns:
            Authorization decision.
        """
        if not context.resource:
            return AuthorizationDecision.not_applicable()

        resource_type = context.resource.type.value
        custom_evaluator = self._custom_policies.get(resource_type)

        if custom_evaluator:
            return await custom_evaluator(context)

        return AuthorizationDecision.not_applicable()
