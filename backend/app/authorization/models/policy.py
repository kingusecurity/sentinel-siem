"""Policy Model for Sentinel SIEM.

Authorization policy domain model.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from sqlalchemy import (
    Column,
    String,
    Boolean,
    DateTime,
    ForeignKey,
    Text,
    Integer,
    Index,
)
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship

from app.infrastructure.database.base import Base, TimestampMixin


class PolicyEffect(str, Enum):
    """Policy effect."""

    ALLOW = "allow"
    DENY = "deny"


class Policy(Base, TimestampMixin):
    """Authorization policy domain model.

    Defines authorization policies for resource access.

    Attributes:
        id: Unique policy identifier.
        name: Policy name.
        description: Policy description.
        effect: Allow or Deny.
        priority: Evaluation priority (higher = earlier).
        is_active: Whether policy is active.
        organization_id: Organization scope.
        resource_type: Target resource type.
        actions: Applicable actions.
        conditions: Policy conditions.
        expires_at: Optional expiration.
    """

    __tablename__ = "authorization_policies"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(255), nullable=False, index=True)
    description = Column(Text, nullable=True)
    effect = Column(String(20), default=PolicyEffect.ALLOW, nullable=False)
    priority = Column(Integer, default=0, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=True)
    resource_type = Column(String(100), nullable=True)
    actions = Column(JSONB, nullable=True)
    conditions = Column(JSONB, nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)

    # Relationships
    rules = relationship("PolicyRule", back_populates="policy", lazy="selectin")

    __table_args__ = (
        Index("ix_policies_organization", "organization_id"),
        Index("ix_policies_resource_type", "resource_type"),
        Index("ix_policies_priority", "priority"),
    )

    @property
    def is_valid(self) -> bool:
        """Check if policy is valid."""
        if not self.is_active:
            return False
        if self.expires_at and datetime.now(timezone.utc) > self.expires_at:
            return False
        return True

    def matches_resource(self, resource_type: str, action: str) -> bool:
        """Check if policy matches a resource and action.

        Args:
            resource_type: Resource type.
            action: Action being performed.

        Returns:
            True if policy matches.
        """
        if self.resource_type and self.resource_type != resource_type:
            return False
        if self.actions and action not in self.actions:
            return False
        return True


class PolicyRule(Base, TimestampMixin):
    """Policy rule domain model.

    Individual rules within a policy.

    Attributes:
        id: Unique rule identifier.
        policy_id: Parent policy.
        rule_type: Rule type (AND, OR, NOT).
        field: Field to evaluate.
        operator: Comparison operator.
        value: Expected value.
        conditions: Nested conditions.
    """

    __tablename__ = "authorization_policy_rules"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    policy_id = Column(UUID(as_uuid=True), ForeignKey("authorization_policies.id"), nullable=False)
    rule_type = Column(String(20), nullable=False)
    field = Column(String(100), nullable=True)
    operator = Column(String(50), nullable=True)
    value = Column(JSONB, nullable=True)
    conditions = Column(JSONB, nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)

    # Relationships
    policy = relationship("Policy", back_populates="rules")

    __table_args__ = (
        Index("ix_policy_rules_policy", "policy_id"),
    )


class PolicyCondition:
    """Policy condition evaluation helper.

    Used for building and evaluating complex conditions.
    """

    def __init__(
        self,
        field: str,
        operator: str,
        value: Any,
    ) -> None:
        """Initialize condition.

        Args:
            field: Field name.
            operator: Comparison operator.
            value: Expected value.
        """
        self.field = field
        self.operator = operator
        self.value = value

    def evaluate(self, context: dict[str, Any]) -> bool:
        """Evaluate condition against context.

        Args:
            context: Evaluation context.

        Returns:
            True if condition is met.
        """
        actual = context.get(self.field)
        if actual is None:
            return False

        if self.operator == "eq":
            return actual == self.value
        elif self.operator == "neq":
            return actual != self.value
        elif self.operator == "in":
            return actual in self.value if isinstance(self.value, list) else False
        elif self.operator == "not_in":
            return actual not in self.value if isinstance(self.value, list) else True
        elif self.operator == "contains":
            return self.value in actual if isinstance(actual, (str, list)) else False
        elif self.operator == "gt":
            return actual > self.value
        elif self.operator == "gte":
            return actual >= self.value
        elif self.operator == "lt":
            return actual < self.value
        elif self.operator == "lte":
            return actual <= self.value

        return False
