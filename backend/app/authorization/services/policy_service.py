"""Policy Service for Sentinel SIEM.

Manages authorization policies.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog

from app.authorization.models.policy import Policy, PolicyRule, PolicyEffect
from app.authorization.audit.authorization_audit import AuthorizationAuditLogger

logger = structlog.get_logger()


class PolicyService:
    """Manages authorization policies.

    Example:
        policy_service = PolicyService(session, audit)
        policy = await policy_service.create_policy(policy_data)
    """

    def __init__(
        self,
        session: Any,
        audit_logger: AuthorizationAuditLogger | None = None,
    ) -> None:
        """Initialize policy service.

        Args:
            session: Database session.
            audit_logger: Audit logger.
        """
        self._session = session
        self._audit = audit_logger

    async def create_policy(
        self,
        name: str,
        effect: PolicyEffect = PolicyEffect.ALLOW,
        description: str | None = None,
        organization_id: uuid.UUID | None = None,
        resource_type: str | None = None,
        actions: list[str] | None = None,
        conditions: dict[str, Any] | None = None,
        priority: int = 0,
    ) -> Policy:
        """Create a new policy.

        Args:
            name: Policy name.
            effect: Allow or Deny.
            description: Policy description.
            organization_id: Organization scope.
            resource_type: Target resource type.
            actions: Applicable actions.
            conditions: Policy conditions.
            priority: Evaluation priority.

        Returns:
            Created policy.
        """
        policy = Policy(
            name=name,
            description=description,
            effect=effect,
            priority=priority,
            organization_id=organization_id,
            resource_type=resource_type,
            actions=actions,
            conditions=conditions,
        )

        self._session.add(policy)
        await self._session.commit()

        logger.info(
            "Policy created",
            policy_id=str(policy.id),
            name=name,
            effect=effect.value,
        )

        return policy

    async def get_policy(self, policy_id: uuid.UUID) -> Policy | None:
        """Get policy by ID.

        Args:
            policy_id: Policy ID.

        Returns:
            Policy or None.
        """
        from sqlalchemy import select

        query = select(Policy).where(Policy.id == policy_id)
        result = await self._session.execute(query)
        return result.scalar_one_or_none()

    async def get_policies_for_resource(
        self,
        resource_type: str,
        organization_id: uuid.UUID | None = None,
    ) -> list[Policy]:
        """Get policies for a resource type.

        Args:
            resource_type: Resource type.
            organization_id: Optional organization filter.

        Returns:
            List of matching policies.
        """
        from sqlalchemy import select
        from datetime import datetime, timezone

        query = select(Policy).where(
            Policy.is_active == True,
            Policy.resource_type == resource_type,
        )

        if organization_id:
            query = query.where(
                Policy.organization_id == organization_id
            )

        query = query.order_by(Policy.priority.desc())

        result = await self._session.execute(query)
        policies = result.scalars().all()

        # Filter out expired
        now = datetime.now(timezone.utc)
        return [
            p for p in policies
            if p.expires_at is None or p.expires_at > now
        ]

    async def update_policy(
        self,
        policy_id: uuid.UUID,
        **kwargs: Any,
    ) -> Policy | None:
        """Update a policy.

        Args:
            policy_id: Policy ID.
            **kwargs: Fields to update.

        Returns:
            Updated policy or None.
        """
        policy = await self.get_policy(policy_id)
        if policy is None:
            return None

        for key, value in kwargs.items():
            if hasattr(policy, key) and key not in ("id", "created_at"):
                setattr(policy, key, value)

        await self._session.commit()

        logger.info(
            "Policy updated",
            policy_id=str(policy_id),
            fields=list(kwargs.keys()),
        )

        return policy

    async def deactivate_policy(self, policy_id: uuid.UUID) -> bool:
        """Deactivate a policy.

        Args:
            policy_id: Policy ID.

        Returns:
            True if deactivated.
        """
        policy = await self.get_policy(policy_id)
        if policy is None:
            return False

        policy.is_active = False
        await self._session.commit()

        logger.info("Policy deactivated", policy_id=str(policy_id))

        return True

    async def add_rule(
        self,
        policy_id: uuid.UUID,
        rule_type: str,
        field: str | None = None,
        operator: str | None = None,
        value: Any = None,
    ) -> PolicyRule:
        """Add a rule to a policy.

        Args:
            policy_id: Policy ID.
            rule_type: Rule type (AND, OR, NOT).
            field: Field to evaluate.
            operator: Comparison operator.
            value: Expected value.

        Returns:
            Created rule.
        """
        rule = PolicyRule(
            policy_id=policy_id,
            rule_type=rule_type,
            field=field,
            operator=operator,
            value=value,
        )

        self._session.add(rule)
        await self._session.commit()

        logger.info(
            "Policy rule added",
            policy_id=str(policy_id),
            rule_type=rule_type,
        )

        return rule
