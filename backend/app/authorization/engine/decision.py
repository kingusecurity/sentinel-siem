"""Authorization Decision for Sentinel SIEM.

Authorization decision model and result types.
"""

from __future__ import annotations

from enum import Enum
from typing import Any
from dataclasses import dataclass, field
from datetime import datetime, timezone


class Decision(str, Enum):
    """Authorization decision."""

    ALLOW = "allow"
    DENY = "deny"
    NOT_APPLICABLE = "not_applicable"
    ERROR = "error"


@dataclass
class AuthorizationDecision:
    """Authorization decision result.

    Contains the decision and metadata about the evaluation.

    Attributes:
        decision: The decision (allow/deny).
        reason: Human-readable reason.
        policy_id: ID of the matching policy.
        evaluated_at: Evaluation timestamp.
        context: Evaluation context.
        cache_ttl: How long to cache this decision.
        metadata: Additional decision metadata.
    """

    decision: Decision
    reason: str = ""
    policy_id: str | None = None
    evaluated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    context: dict[str, Any] = field(default_factory=dict)
    cache_ttl: int = 300  # 5 minutes default
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_allowed(self) -> bool:
        """Check if decision allows access."""
        return self.decision == Decision.ALLOW

    @property
    def is_denied(self) -> bool:
        """Check if decision denies access."""
        return self.decision == Decision.DENY

    @property
    def is_not_applicable(self) -> bool:
        """Check if decision is not applicable."""
        return self.decision == Decision.NOT_APPLICABLE

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Decision as dictionary.
        """
        return {
            "decision": self.decision.value,
            "reason": self.reason,
            "policy_id": self.policy_id,
            "evaluated_at": self.evaluated_at.isoformat(),
            "cache_ttl": self.cache_ttl,
            "metadata": self.metadata,
        }

    @classmethod
    def allow(
        cls,
        reason: str = "Access granted",
        policy_id: str | None = None,
        **kwargs: Any,
    ) -> AuthorizationDecision:
        """Create an allow decision.

        Args:
            reason: Allow reason.
            policy_id: Matching policy ID.

        Returns:
            Allow decision.
        """
        return cls(
            decision=Decision.ALLOW,
            reason=reason,
            policy_id=policy_id,
            **kwargs,
        )

    @classmethod
    def deny(
        cls,
        reason: str = "Access denied",
        policy_id: str | None = None,
        **kwargs: Any,
    ) -> AuthorizationDecision:
        """Create a deny decision.

        Args:
            reason: Deny reason.
            policy_id: Matching policy ID.

        Returns:
            Deny decision.
        """
        return cls(
            decision=Decision.DENY,
            reason=reason,
            policy_id=policy_id,
            **kwargs,
        )

    @classmethod
    def not_applicable(
        cls,
        reason: str = "No matching policy",
        **kwargs: Any,
    ) -> AuthorizationDecision:
        """Create a not applicable decision.

        Args:
            reason: Reason.

        Returns:
            Not applicable decision.
        """
        return cls(
            decision=Decision.NOT_APPLICABLE,
            reason=reason,
            **kwargs,
        )

    @classmethod
    def error(
        cls,
        reason: str = "Evaluation error",
        **kwargs: Any,
    ) -> AuthorizationDecision:
        """Create an error decision.

        Args:
            reason: Error reason.

        Returns:
            Error decision.
        """
        return cls(
            decision=Decision.ERROR,
            reason=reason,
            cache_ttl=0,  # Don't cache errors
            **kwargs,
        )
