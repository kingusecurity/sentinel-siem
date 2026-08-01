"""Risk Calculation Domain Service for Sentinel SIEM.

Pure business logic for calculating risk scores.
No infrastructure dependencies.

Example:
    service = RiskCalculationService()
    score = service.calculate_risk_score(findings, assets)
"""

from __future__ import annotations

from typing import Any

from app.domain.value_objects.severity import Severity
from app.domain.value_objects.risk_score import RiskScore
from app.domain.common.constants import (
    RISK_SCORE_MIN,
    RISK_SCORE_MAX,
    SEVERITY_NONE,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL,
)


class RiskCalculationService:
    """Domain service for risk calculation.

    Calculates risk scores based on findings, assets,
    and business rules.

    Business Rules:
    - Risk score is between 0.0 and 100.0
    - Critical findings contribute more to risk
    - Asset criticality increases risk
    - Multiple findings compound risk
    """

    # Severity weights for risk calculation
    SEVERITY_WEIGHTS = {
        SEVERITY_NONE: 0.0,
        SEVERITY_INFO: 5.0,
        SEVERITY_LOW: 15.0,
        SEVERITY_MEDIUM: 35.0,
        SEVERITY_HIGH: 65.0,
        SEVERITY_CRITICAL: 90.0,
    }

    def calculate_risk_score(
        self,
        findings: list[Any],
        assets: list[Any] | None = None,
    ) -> RiskScore:
        """Calculate overall risk score.

        Args:
            findings: List of finding entities.
            assets: Optional list of asset entities.

        Returns:
            Calculated risk score.
        """
        if not findings:
            return RiskScore(RISK_SCORE_MIN)

        # Calculate base risk from findings
        base_risk = self._calculate_findings_risk(findings)

        # Apply asset criticality multiplier
        asset_multiplier = self._calculate_asset_multiplier(assets) if assets else 1.0

        # Apply compounding factor for multiple findings
        compounding_factor = self._calculate_compounding_factor(len(findings))

        # Calculate final risk score
        final_risk = base_risk * asset_multiplier * compounding_factor

        # Cap at maximum
        final_risk = min(final_risk, RISK_SCORE_MAX)

        return RiskScore(round(final_risk, 2))

    def _calculate_findings_risk(self, findings: list[Any]) -> float:
        """Calculate risk from findings."""
        if not findings:
            return 0.0

        total_risk = 0.0
        for finding in findings:
            if hasattr(finding, 'severity'):
                severity_value = finding.severity.value
                weight = self.SEVERITY_WEIGHTS.get(severity_value, 0.0)
                total_risk += weight

        # Average risk with some compounding
        avg_risk = total_risk / len(findings)

        # Add bonus for having multiple findings
        compound_bonus = min(len(findings) * 2.0, 20.0)

        return min(avg_risk + compound_bonus, RISK_SCORE_MAX)

    def _calculate_asset_multiplier(self, assets: list[Any]) -> float:
        """Calculate multiplier based on asset criticality."""
        if not assets:
            return 1.0

        critical_count = sum(1 for a in assets if hasattr(a, 'is_critical') and a.is_critical)
        total_count = len(assets)

        if total_count == 0:
            return 1.0

        # Critical assets increase risk
        critical_ratio = critical_count / total_count
        return 1.0 + (critical_ratio * 0.5)  # Up to 50% increase

    def _calculate_compounding_factor(self, finding_count: int) -> float:
        """Calculate compounding factor for multiple findings."""
        if finding_count <= 1:
            return 1.0

        # Logarithmic compounding to prevent runaway risk
        import math
        return 1.0 + (math.log(finding_count) * 0.1)

    def calculate_finding_risk(self, severity: Severity) -> RiskScore:
        """Calculate risk score for a single finding.

        Args:
            severity: The finding severity.

        Returns:
            Risk score for the finding.
        """
        weight = self.SEVERITY_WEIGHTS.get(severity.value, 0.0)
        return RiskScore(weight)

    def get_risk_level(self, score: RiskScore) -> str:
        """Get human-readable risk level.

        Args:
            score: The risk score.

        Returns:
            Risk level string.
        """
        if score.is_low:
            return "Low"
        elif score.is_medium:
            return "Medium"
        elif score.is_high:
            return "High"
        else:
            return "Critical"
