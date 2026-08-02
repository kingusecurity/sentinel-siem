"""Finding Model for Sentinel SIEM.

Canonical finding definition - the unified model for all scanner results.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.normalization.canonical.severity import Severity
from app.normalization.canonical.confidence import Confidence
from app.normalization.canonical.evidence import Evidence
from app.normalization.canonical.reference import Reference
from app.normalization.canonical.remediation import Remediation
from app.normalization.canonical.asset import Asset


@dataclass(frozen=True)
class CanonicalFinding:
    """Immutable canonical finding.

    The unified finding model for all normalized scanner results.

    Attributes:
        finding_id: Unique finding identifier.
        asset_id: Asset identifier.
        scanner_id: Scanner that detected the finding.
        title: Finding title.
        description: Finding description.
        severity: Finding severity.
        confidence: Detection confidence.
        category: Finding category.
        evidence: Supporting evidence.
        references: External references.
        cve_ids: CVE identifiers.
        cwe_ids: CWE identifiers.
        cvss_score: CVSS score.
        cvss_vector: CVSS vector.
        affected_service: Affected service.
        affected_port: Affected port.
        protocol: Protocol.
        url: Affected URL.
        remediation: Remediation guidance.
        tags: Finding tags.
        discovery_time: Discovery timestamp.
        raw_metadata: Raw scanner metadata.
        scanner_finding_id: Original scanner finding ID.
        normalized_at: Normalization timestamp.
    """

    finding_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    asset_id: str = ""
    scanner_id: str = ""
    title: str = ""
    description: str = ""
    severity: Severity = Severity.UNKNOWN
    confidence: Confidence = Confidence.UNKNOWN
    category: str = ""
    evidence: list[Evidence] = field(default_factory=list)
    references: list[Reference] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str = ""
    affected_service: str = ""
    affected_port: int | None = None
    protocol: str = ""
    url: str = ""
    remediation: list[Remediation] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    discovery_time: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    raw_metadata: dict[str, Any] = field(default_factory=dict)
    scanner_finding_id: str = ""
    normalized_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def has_cve(self) -> bool:
        """Check if has CVE."""
        return bool(self.cve_ids)

    @property
    def has_cwe(self) -> bool:
        """Check if has CWE."""
        return bool(self.cwe_ids)

    @property
    def has_cvss(self) -> bool:
        """Check if has CVSS score."""
        return self.cvss_score is not None

    @property
    def has_evidence(self) -> bool:
        """Check if has evidence."""
        return bool(self.evidence)

    @property
    def has_references(self) -> bool:
        """Check if has references."""
        return bool(self.references)

    @property
    def has_remediation(self) -> bool:
        """Check if has remediation."""
        return bool(self.remediation)

    @property
    def is_critical(self) -> bool:
        """Check if critical severity."""
        return self.severity == Severity.CRITICAL

    @property
    def is_confirmed(self) -> bool:
        """Check if confirmed confidence."""
        return self.confidence == Confidence.CONFIRMED

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "finding_id": self.finding_id,
            "asset_id": self.asset_id,
            "scanner_id": self.scanner_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "category": self.category,
            "evidence": [e.to_dict() for e in self.evidence],
            "references": [r.to_dict() for r in self.references],
            "cve_ids": self.cve_ids,
            "cwe_ids": self.cwe_ids,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "affected_service": self.affected_service,
            "affected_port": self.affected_port,
            "protocol": self.protocol,
            "url": self.url,
            "remediation": [r.to_dict() for r in self.remediation],
            "tags": self.tags,
            "discovery_time": self.discovery_time.isoformat(),
            "raw_metadata": self.raw_metadata,
            "scanner_finding_id": self.scanner_finding_id,
            "normalized_at": self.normalized_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CanonicalFinding:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            CanonicalFinding instance.
        """
        from app.normalization.canonical.evidence import Evidence
        from app.normalization.canonical.reference import Reference
        from app.normalization.canonical.remediation import Remediation

        return cls(
            finding_id=data.get("finding_id", str(uuid.uuid4())),
            asset_id=data.get("asset_id", ""),
            scanner_id=data.get("scanner_id", ""),
            title=data.get("title", ""),
            description=data.get("description", ""),
            severity=Severity(data.get("severity", "unknown")),
            confidence=Confidence(data.get("confidence", "unknown")),
            category=data.get("category", ""),
            evidence=[Evidence.from_dict(e) for e in data.get("evidence", [])],
            references=[Reference.from_dict(r) for r in data.get("references", [])],
            cve_ids=data.get("cve_ids", []),
            cwe_ids=data.get("cwe_ids", []),
            cvss_score=data.get("cvss_score"),
            cvss_vector=data.get("cvss_vector", ""),
            affected_service=data.get("affected_service", ""),
            affected_port=data.get("affected_port"),
            protocol=data.get("protocol", ""),
            url=data.get("url", ""),
            remediation=[Remediation.from_dict(r) for r in data.get("remediation", [])],
            tags=data.get("tags", []),
            discovery_time=datetime.fromisoformat(data.get("discovery_time", datetime.now(timezone.utc).isoformat())),
            raw_metadata=data.get("raw_metadata", {}),
            scanner_finding_id=data.get("scanner_finding_id", ""),
            normalized_at=datetime.fromisoformat(data.get("normalized_at", datetime.now(timezone.utc).isoformat())),
        )
