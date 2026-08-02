"""Canonical Models for Sentinel SIEM.

Unified canonical models for normalized findings.
"""

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.asset import Asset, AssetType, AssetCriticality
from app.normalization.canonical.evidence import (
    Evidence,
    PortEvidence,
    HttpEvidence,
    VulnEvidence,
)
from app.normalization.canonical.reference import (
    Reference,
    ReferenceType,
    CVEReference,
    CWEReference,
    MITREAttackReference,
)
from app.normalization.canonical.remediation import (
    Remediation,
    RemediationType,
    RemediationEffort,
    PatchRemediation,
    ConfigurationRemediation,
)
from app.normalization.canonical.severity import Severity
from app.normalization.canonical.confidence import Confidence

__all__ = [
    # Finding
    "CanonicalFinding",
    # Asset
    "Asset",
    "AssetType",
    "AssetCriticality",
    # Evidence
    "Evidence",
    "PortEvidence",
    "HttpEvidence",
    "VulnEvidence",
    # Reference
    "Reference",
    "ReferenceType",
    "CVEReference",
    "CWEReference",
    "MITREAttackReference",
    # Remediation
    "Remediation",
    "RemediationType",
    "RemediationEffort",
    "PatchRemediation",
    "ConfigurationRemediation",
    # Severity
    "Severity",
    # Confidence
    "Confidence",
]
