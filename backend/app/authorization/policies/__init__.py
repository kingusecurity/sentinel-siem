"""Authorization Policies for Sentinel SIEM.

Pre-defined authorization policies.
"""

from app.authorization.policies.base import BasePolicy as Policy, BasePolicy, PolicyRegistry
from app.authorization.policies.assessment import AssessmentPolicy
from app.authorization.policies.asset import AssetPolicy
from app.authorization.policies.report import ReportPolicy
from app.authorization.policies.plugin import PluginPolicy
from app.authorization.policies.administration import AdministrationPolicy
from app.authorization.policies.registry import get_policy_registry

__all__ = [
    "Policy",
    "BasePolicy",
    "PolicyRegistry",
    "AssessmentPolicy",
    "AssetPolicy",
    "ReportPolicy",
    "PluginPolicy",
    "AdministrationPolicy",
    "get_policy_registry",
]
