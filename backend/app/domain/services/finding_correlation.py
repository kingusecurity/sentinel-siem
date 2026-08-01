"""Finding Correlation Domain Service for Sentinel SIEM.

Pure business logic for correlating findings across assets and time.
No infrastructure dependencies.

Example:
    service = FindingCorrelationService()
    correlations = service.correlate_findings(findings)
"""

from __future__ import annotations

from typing import Any
from dataclasses import dataclass, field

from app.domain.value_objects.severity import Severity


@dataclass(frozen=True)
class FindingCorrelation:
    """Represents a correlation between findings.

    Attributes:
        finding_ids: IDs of correlated findings.
        correlation_type: Type of correlation.
        confidence: Confidence score (0.0-1.0).
        description: Description of the correlation.
    """

    finding_ids: list[str]
    correlation_type: str
    confidence: float
    description: str = ""


class FindingCorrelationService:
    """Domain service for finding correlation.

    Identifies relationships between findings to provide
    a comprehensive view of security posture.

    Business Rules:
    - Findings affecting the same asset may be correlated
    - Findings with similar patterns may be related
    - Temporal proximity indicates potential correlation
    - Critical findings should be prioritized in correlation
    """

    def correlate_findings(self, findings: list[Any]) -> list[FindingCorrelation]:
        """Find correlations between findings.

        Args:
            findings: List of finding entities.

        Returns:
            List of correlations found.
        """
        correlations: list[FindingCorrelation] = []

        if len(findings) < 2:
            return correlations

        # Check for asset-based correlations
        asset_correlations = self._correlate_by_asset(findings)
        correlations.extend(asset_correlations)

        # Check for severity-based patterns
        severity_correlations = self._correlate_by_severity_pattern(findings)
        correlations.extend(severity_correlations)

        # Check for temporal proximity
        temporal_correlations = self._correlate_by_time(findings)
        correlations.extend(temporal_correlations)

        return correlations

    def _correlate_by_asset(self, findings: list[Any]) -> list[FindingCorrelation]:
        """Find findings affecting the same asset."""
        correlations: list[FindingCorrelation] = []
        asset_findings: dict[str, list[str]] = {}

        for finding in findings:
            if hasattr(finding, 'asset_id') and finding.asset_id:
                asset_id = str(finding.asset_id)
                if asset_id not in asset_findings:
                    asset_findings[asset_id] = []
                asset_findings[asset_id].append(str(finding.id))

        for asset_id, finding_ids in asset_findings.items():
            if len(finding_ids) > 1:
                correlations.append(FindingCorrelation(
                    finding_ids=finding_ids,
                    correlation_type="asset_based",
                    confidence=0.9,
                    description=f"Multiple findings affect asset {asset_id}",
                ))

        return correlations

    def _correlate_by_severity_pattern(self, findings: list[Any]) -> list[FindingCorrelation]:
        """Find findings with similar severity patterns."""
        correlations: list[FindingCorrelation] = []

        # Group by severity
        severity_groups: dict[int, list[str]] = {}
        for finding in findings:
            if hasattr(finding, 'severity'):
                sev_value = finding.severity.value
                if sev_value not in severity_groups:
                    severity_groups[sev_value] = []
                severity_groups[sev_value].append(str(finding.id))

        # Multiple high/critical findings may indicate attack pattern
        for sev_value, finding_ids in severity_groups.items():
            if sev_value >= Severity.high().value and len(finding_ids) >= 2:
                correlations.append(FindingCorrelation(
                    finding_ids=finding_ids,
                    correlation_type="severity_pattern",
                    confidence=0.7,
                    description=f"Multiple {Severity(sev_value).label} severity findings",
                ))

        return correlations

    def _correlate_by_time(self, findings: list[Any]) -> list[FindingCorrelation]:
        """Find findings discovered close in time."""
        correlations: list[FindingCorrelation] = []

        # Sort by discovery time
        dated_findings = [
            (f, f.discovered_at)
            for f in findings
            if hasattr(f, 'discovered_at') and f.discovered_at
        ]

        if len(dated_findings) < 2:
            return correlations

        dated_findings.sort(key=lambda x: x[1])

        # Check for findings within 1 hour
        for i in range(len(dated_findings) - 1):
            f1, t1 = dated_findings[i]
            f2, t2 = dated_findings[i + 1]

            time_diff = (t2 - t1).total_seconds()
            if time_diff < 3600:  # Within 1 hour
                correlations.append(FindingCorrelation(
                    finding_ids=[str(f1.id), str(f2.id)],
                    correlation_type="temporal",
                    confidence=0.6,
                    description="Findings discovered within 1 hour",
                ))

        return correlations

    def prioritize_findings(self, findings: list[Any]) -> list[Any]:
        """Prioritize findings based on severity and other factors.

        Args:
            findings: List of findings to prioritize.

        Returns:
            Prioritized list of findings.
        """
        def priority_key(finding: Any) -> tuple:
            severity_value = finding.severity.value if hasattr(finding, 'severity') else 0
            risk_value = finding.risk_score.value if hasattr(finding, 'risk_score') else 0
            # Higher severity and risk = higher priority (sort descending)
            return (-severity_value, -risk_value)

        return sorted(findings, key=priority_key)
