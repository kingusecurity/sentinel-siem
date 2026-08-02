"""Authorization Engine for Sentinel SIEM.

Core authorization evaluation engine.
"""

from app.authorization.engine.evaluator import PolicyEvaluator
from app.authorization.engine.resolver import PermissionResolver
from app.authorization.engine.decision import AuthorizationDecision, Decision
from app.authorization.engine.cache import PermissionCache
from app.authorization.engine.engine import AuthorizationEngine

__all__ = [
    "PolicyEvaluator",
    "PermissionResolver",
    "AuthorizationDecision",
    "Decision",
    "PermissionCache",
    "AuthorizationEngine",
]
