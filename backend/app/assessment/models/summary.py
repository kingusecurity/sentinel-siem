"""Summary Model for Sentinel SIEM.

Assessment summary entities for aggregated results.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Column,
    String,
    DateTime,
    ForeignKey,
    Integer,
    Float,
    Index,
    JSON,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from app.infrastructure.database.base import Base, TimestampMixin


class AssessmentSummary(Base, TimestampMixin):
    """Assessment summary domain model.

    Aggregated results and statistics for an assessment.

    Attributes:
        id: Unique summary identifier.
        assessment_id: Associated assessment.
        total_findings: Total findings count.
        critical_findings: Critical findings.
        high_findings: High findings.
        medium_findings: Medium findings.
        low_findings: Low findings.
        informational_findings: Informational findings.
        risk_score: Overall risk score (0-100).
        risk_level: Risk level (critical, high, medium, low, info).
        findings_by_type: Findings grouped by type.
        findings_by_severity: Findings grouped by severity.
        scanner_summaries: Per-scanner result summaries.
        recommendations: Top recommendations.
        compliance_status: Compliance status if applicable.
        raw_results: Raw assessment results.
        generated_at: Summary generation time.
    """

    __tablename__ = "assessment_summaries"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    assessment_id = Column(UUID(as_uuid=True), ForeignKey("assessments.id"), nullable=False, unique=True, index=True)
    total_findings = Column(Integer, default=0, nullable=False)
    critical_findings = Column(Integer, default=0, nullable=False)
    high_findings = Column(Integer, default=0, nullable=False)
    medium_findings = Column(Integer, default=0, nullable=False)
    low_findings = Column(Integer, default=0, nullable=False)
    informational_findings = Column(Integer, default=0, nullable=False)
    risk_score = Column(Float, default=0.0, nullable=False)
    risk_level = Column(String(20), nullable=True)
    findings_by_type = Column(JSON, default=dict, nullable=False)
    findings_by_severity = Column(JSON, default=dict, nullable=False)
    scanner_summaries = Column(JSON, default=dict, nullable=False)
    recommendations = Column(JSON, default=list, nullable=False)
    compliance_status = Column(JSON, nullable=True)
    raw_results = Column(JSON, nullable=True)
    generated_at = Column(DateTime(timezone=True), nullable=True)

    # Relationships
    assessment = relationship("Assessment", back_populates="summary")

    @property
    def has_findings(self) -> bool:
        """Check if assessment has any findings."""
        return self.total_findings > 0

    @property
    def has_critical(self) -> bool:
        """Check if assessment has critical findings."""
        return self.critical_findings > 0

    @property
    def severity_distribution(self) -> dict[str, int]:
        """Get severity distribution.

        Returns:
            Dictionary of severity counts.
        """
        return {
            "critical": self.critical_findings,
            "high": self.high_findings,
            "medium": self.medium_findings,
            "low": self.low_findings,
            "informational": self.informational_findings,
        }

    def calculate_risk_score(self) -> float:
        """Calculate risk score based on findings.

        Returns:
            Risk score (0-100).
        """
        if self.total_findings == 0:
            return 0.0

        # Weighted scoring
        weights = {
            "critical": 10.0,
            "high": 5.0,
            "medium": 2.0,
            "low": 1.0,
            "informational": 0.1,
        }

        weighted_sum = (
            self.critical_findings * weights["critical"]
            + self.high_findings * weights["high"]
            + self.medium_findings * weights["medium"]
            + self.low_findings * weights["low"]
            + self.informational_findings * weights["informational"]
        )

        # Normalize to 0-100 scale
        max_possible = self.total_findings * weights["critical"]
        if max_possible > 0:
            score = (weighted_sum / max_possible) * 100
        else:
            score = 0.0

        self.risk_score = min(100.0, score)
        return self.risk_score

    def determine_risk_level(self) -> str:
        """Determine risk level from score.

        Returns:
            Risk level string.
        """
        if self.risk_score >= 80:
            self.risk_level = "critical"
        elif self.risk_score >= 60:
            self.risk_level = "high"
        elif self.risk_score >= 40:
            self.risk_level = "medium"
        elif self.risk_score >= 20:
            self.risk_level = "low"
        else:
            self.risk_level = "informational"
        return self.risk_level

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "id": str(self.id),
            "assessment_id": str(self.assessment_id),
            "total_findings": self.total_findings,
            "critical_findings": self.critical_findings,
            "high_findings": self.high_findings,
            "medium_findings": self.medium_findings,
            "low_findings": self.low_findings,
            "informational_findings": self.informational_findings,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "findings_by_type": self.findings_by_type,
            "findings_by_severity": self.findings_by_severity,
            "scanner_summaries": self.scanner_summaries,
            "recommendations": self.recommendations,
            "compliance_status": self.compliance_status,
            "raw_results": self.raw_results,
            "generated_at": self.generated_at.isoformat() if self.generated_at else None,
            "has_findings": self.has_findings,
            "has_critical": self.has_critical,
            "severity_distribution": self.severity_distribution,
        }
