"""Correlated Finding Model for Sentinel SIEM Correlation Engine.

Correlated finding definition - the unified model for correlated results.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.normalization.canonical.severity import Severity
from app.normalization.canonical.evidence import Evidence
from app.normalization.canonical.reference import Reference
from app.normalization.canonical.remediation import Remediation
from app.normalization.canonical.asset import Asset
from app.correlation.models.confidence import ConfidenceScore
from app.correlation.models.evidence_bundle import EvidenceBundle
from app.correlation.models.provenance import ProvenanceChain


@dataclass(frozen=True)
class CorrelatedFinding:
    """Immutable correlated finding.

    The unified finding model for correlated scanner results.

    Attributes:
        correlation_id: Unique correlation identifier.
        canonical_finding_ids: Source canonical finding IDs.
        title: Finding title.
        description: Finding description.
        severity: Unified severity.
        confidence: Confidence score.
        affected_asset: Affected asset.
        affected_service: Affected service.
        affected_port: Affected port.
        affected_url: Affected URL.
        evidence_bundle: Bundled evidence.
        scanner_sources: Scanner sources.
        references: External references.
        cve_ids: CVE identifiers.
        cwe_ids: CWE identifiers.
        cvss_score: CVSS score.
        cvss_vector: CVSS vector.
        attack_techniques: MITRE ATT&CK techniques.
        capec_ids: CAPEC identifiers.
        owasp_top_10: OWASP Top 10 references.
        recommendations: Recommendations.
        discovery_timeline: Discovery timeline.
        correlation_metadata: Correlation metadata.
        provenance: Provenance chain.
        correlated_at: Correlation timestamp.
        tags: Finding tags.
    """

    correlation_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    canonical_finding_ids: list[str] = field(default_factory=list)
    title: str = ""
    description: str = ""
    severity: Severity = Severity.UNKNOWN
    confidence: ConfidenceScore = field(default_factory=ConfidenceScore)
    affected_asset: Asset = field(default_factory=Asset)
    affected_service: str = ""
    affected_port: int | None = None
    affected_url: str = ""
    evidence_bundle: EvidenceBundle = field(default_factory=EvidenceBundle)
    scanner_sources: list[str] = field(default_factory=list)
    references: list[Reference] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str = ""
    attack_techniques: list[str] = field(default_factory=list)
    capec_ids: list[str] = field(default_factory=list)
    owasp_top_10: list[str] = field(default_factory=list)
    recommendations: list[Remediation] = field(default_factory=list)
    discovery_timeline: list[datetime] = field(default_factory=list)
    correlation_metadata: dict[str, Any] = field(default_factory=dict)
    provenance: ProvenanceChain = field(default_factory=ProvenanceChain)
    correlated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    tags: list[str] = field(default_factory=list)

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
        return self.evidence_bundle.has_evidence

    @property
    def has_references(self) -> bool:
        """Check if has references."""
        return bool(self.references)

    @property
    def has_recommendations(self) -> bool:
        """Check if has recommendations."""
        return bool(self.recommendations)

    @property
    def has_attack_techniques(self) -> bool:
        """Check if has ATT&CK techniques."""
        return bool(self.attack_techniques)

    @property
    def scanner_count(self) -> int:
        """Get unique scanner count."""
        return len(set(self.scanner_sources))

    @property
    def is_high_confidence(self) -> bool:
        """Check if high confidence."""
        return self.confidence.is_high

    @property
    def is_critical(self) -> bool:
        """Check if critical severity."""
        return self.severity == Severity.CRITICAL

    @property
    def discovery_start(self) -> datetime | None:
        """Get earliest discovery time."""
        if not self.discovery_timeline:
            return None
        return min(self.discovery_timeline)

    @property
    def discovery_end(self) -> datetime | None:
        """Get latest discovery time."""
        if not self.discovery_timeline:
            return None
        return max(self.discovery_timeline)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "correlation_id": self.correlation_id,
            "canonical_finding_ids": self.canonical_finding_ids,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": self.confidence.to_dict(),
            "affected_asset": self.affected_asset.to_dict(),
            "affected_service": self.affected_service,
            "affected_port": self.affected_port,
            "affected_url": self.affected_url,
            "evidence_bundle": self.evidence_bundle.to_dict(),
            "scanner_sources": self.scanner_sources,
            "references": [r.to_dict() for r in self.references],
            "cve_ids": self.cve_ids,
            "cwe_ids": self.cwe_ids,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "attack_techniques": self.attack_techniques,
            "capec_ids": self.capec_ids,
            "owasp_top_10": self.owasp_top_10,
            "recommendations": [r.to_dict() for r in self.recommendations],
            "discovery_timeline": [d.isoformat() for d in self.discovery_timeline],
            "correlation_metadata": self.correlation_metadata,
            "provenance": self.provenance.to_dict(),
            "correlated_at": self.correlated_at.isoformat(),
            "tags": self.tags,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CorrelatedFinding:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            CorrelatedFinding instance.
        """
        from app.normalization.canonical.reference import Reference
        from app.normalization.canonical.remediation import Remediation

        return cls(
            correlation_id=data.get("correlation_id", str(uuid.uuid4())),
            canonical_finding_ids=data.get("canonical_finding_ids", []),
            title=data.get("title", ""),
            description=data.get("description", ""),
            severity=Severity(data.get("severity", "unknown")),
            confidence=ConfidenceScore.from_dict(data.get("confidence", {})),
            affected_asset=Asset.from_dict(data.get("affected_asset", {})),
            affected_service=data.get("affected_service", ""),
            affected_port=data.get("affected_port"),
            affected_url=data.get("affected_url", ""),
            evidence_bundle=EvidenceBundle.from_dict(data.get("evidence_bundle", {})),
            scanner_sources=data.get("scanner_sources", []),
            references=[Reference.from_dict(r) for r in data.get("references", [])],
            cve_ids=data.get("cve_ids", []),
            cwe_ids=data.get("cwe_ids", []),
            cvss_score=data.get("cvss_score"),
            cvss_vector=data.get("cvss_vector", ""),
            attack_techniques=data.get("attack_techniques", []),
            capec_ids=data.get("capec_ids", []),
            owasp_top_10=data.get("owasp_top_10", []),
            recommendations=[Remediation.from_dict(r) for r in data.get("recommendations", [])],
            discovery_timeline=[datetime.fromisoformat(d) for d in data.get("discovery_timeline", [])],
            correlation_metadata=data.get("correlation_metadata", {}),
            provenance=ProvenanceChain.from_dict(data.get("provenance", {})),
            correlated_at=datetime.fromisoformat(data.get("correlated_at", datetime.now(timezone.utc).isoformat())),
            tags=data.get("tags", []),
        )
