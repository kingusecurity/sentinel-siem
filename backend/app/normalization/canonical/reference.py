"""Reference Model for Sentinel SIEM.

Canonical reference definitions.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ReferenceType(str, Enum):
    """Reference types."""

    CVE = "cve"
    CWE = "cwe"
    CVSS = "cvss"
    MITRE_ATTACK = "mitre_attack"
    CAPEC = "capec"
    OWASP_TOP_10 = "owasp_top_10"
    OWASP_API = "owasp_api"
    NIST = "nist"
    CIS = "cis"
    DISA_STIG = "disa_stig"
    EXPLOIT_DB = "exploit_db"
    VULNERABILITY_DB = "vulnerability_db"
    VENDOR_ADVISORY = "vendor_advisory"
    DOCUMENTATION = "documentation"
    OTHER = "other"


@dataclass(frozen=True)
class Reference:
    """Immutable reference record.

    Reference to external vulnerability databases or standards.

    Attributes:
        reference_id: Unique reference identifier.
        reference_type: Type of reference.
        value: Reference value (e.g., CVE ID).
        url: Reference URL.
        description: Reference description.
        source: Reference source.
    """

    reference_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    reference_type: ReferenceType = ReferenceType.OTHER
    value: str = ""
    url: str = ""
    description: str = ""
    source: str = ""

    @property
    def is_cve(self) -> bool:
        """Check if reference is CVE."""
        return self.reference_type == ReferenceType.CVE

    @property
    def is_cwe(self) -> bool:
        """Check if reference is CWE."""
        return self.reference_type == ReferenceType.CWE

    @property
    def is_cvss(self) -> bool:
        """Check if reference is CVSS."""
        return self.reference_type == ReferenceType.CVSS

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "reference_id": self.reference_id,
            "reference_type": self.reference_type.value,
            "value": self.value,
            "url": self.url,
            "description": self.description,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Reference:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            Reference instance.
        """
        return cls(
            reference_id=data.get("reference_id", str(uuid.uuid4())),
            reference_type=ReferenceType(data.get("reference_type", "other")),
            value=data.get("value", ""),
            url=data.get("url", ""),
            description=data.get("description", ""),
            source=data.get("source", ""),
        )


@dataclass(frozen=True)
class CVEReference(Reference):
    """CVE reference."""

    cvss_score: float | None = None
    cvss_vector: str = ""
    severity: str = ""

    def __post_init__(self) -> None:
        """Set reference type."""
        object.__setattr__(self, 'reference_type', ReferenceType.CVE)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        base = super().to_dict()
        base.update({
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "severity": self.severity,
        })
        return base


@dataclass(frozen=True)
class CWEReference(Reference):
    """CWE reference."""

    cwe_id: str = ""
    name: str = ""
    description: str = ""
    weakness_absence: str = ""

    def __post_init__(self) -> None:
        """Set reference type."""
        object.__setattr__(self, 'reference_type', ReferenceType.CWE)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        base = super().to_dict()
        base.update({
            "cwe_id": self.cwe_id,
            "name": self.name,
            "weakness_absence": self.weakness_absence,
        })
        return base


@dataclass(frozen=True)
class MITREAttackReference(Reference):
    """MITRE ATT&CK reference."""

    technique_id: str = ""
    technique_name: str = ""
    tactic: str = ""

    def __post_init__(self) -> None:
        """Set reference type."""
        object.__setattr__(self, 'reference_type', ReferenceType.MITRE_ATTACK)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        base = super().to_dict()
        base.update({
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic": self.tactic,
        })
        return base
