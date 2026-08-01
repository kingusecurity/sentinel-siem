"""FindingFactory for Sentinel SIEM.

Factory for creating Finding entities with proper initialization.
No infrastructure dependencies.

Example:
    factory = FindingFactory()
    finding = factory.create(
        title="SQL Injection",
        severity=Severity.HIGH,
        asset_id=asset.id
    )
"""

from __future__ import annotations

from typing import Any

from app.domain.common.factory import Factory
from app.domain.common.identifier import Identifier
from app.domain.entities.finding import Finding, FindingId
from app.domain.value_objects.severity import Severity
from app.domain.value_objects.risk_score import RiskScore
from app.domain.services.severity_calculation import SeverityCalculationService


class FindingFactory(Factory[Finding]):
    """Factory for creating Finding entities.

    Handles severity calculation and proper initialization.

    Business Rules:
    - Finding must have a title
    - Severity should be calculated if not provided
    - Risk score is calculated based on severity
    """

    def __init__(self) -> None:
        """Initialize the factory."""
        self._severity_service = SeverityCalculationService()

    def create(
        self,
        title: str,
        description: str = "",
        severity: Severity | None = None,
        cvss_score: float | None = None,
        asset_id: Identifier | None = None,
        assessment_id: Identifier | None = None,
        recommendation: str = "",
        **kwargs: Any,
    ) -> Finding:
        """Create a new finding.

        Args:
            title: The finding title.
            description: The finding description.
            severity: Optional severity level.
            cvss_score: Optional CVSS score for severity calculation.
            asset_id: The affected asset ID.
            assessment_id: The assessment ID.
            recommendation: Remediation recommendation.

        Returns:
            A new Finding instance.
        """
        # Calculate severity if not provided
        if severity is None and cvss_score is not None:
            severity = self._severity_service.calculate_cvss_severity(cvss_score)
        elif severity is None:
            severity = Severity.medium()

        # Calculate risk score based on severity
        risk_score = self._severity_service._score_to_risk_score(severity) if hasattr(self._severity_service, '_score_to_risk_score') else RiskScore(severity.value * 18.0)

        finding = Finding.create(
            title=title,
            description=description,
            severity=severity,
            asset_id=asset_id,
            assessment_id=assessment_id,
        )

        finding.risk_score = risk_score
        finding.recommendation = recommendation

        return finding

    def create_critical(
        self,
        title: str,
        description: str = "",
        asset_id: Identifier | None = None,
        assessment_id: Identifier | None = None,
    ) -> Finding:
        """Create a critical finding."""
        return self.create(
            title=title,
            description=description,
            severity=Severity.critical(),
            asset_id=asset_id,
            assessment_id=assessment_id,
        )

    def create_from_cvss(
        self,
        title: str,
        cvss_score: float,
        description: str = "",
        asset_id: Identifier | None = None,
        assessment_id: Identifier | None = None,
    ) -> Finding:
        """Create a finding from CVSS score."""
        return self.create(
            title=title,
            description=description,
            cvss_score=cvss_score,
            asset_id=asset_id,
            assessment_id=assessment_id,
        )
