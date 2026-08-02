"""Consistency Validator for Sentinel SIEM Reporting Engine.

Report consistency validation.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.reporting.models.report import Report

logger = structlog.get_logger()


class ConsistencyValidator:
    """Consistency validator.

    Validates report consistency.

    Example:
        validator = ConsistencyValidator()
        result = validator.validate(report)
    """

    def __init__(self) -> None:
        """Initialize validator."""
        pass

    def validate(self, report: Report) -> dict[str, Any]:
        """Validate consistency.

        Args:
            report: Report to validate.

        Returns:
            Validation result.
        """
        issues = []

        # Check finding-asset consistency
        finding_assets = set()
        for detail in report.technical.findings:
            for asset in detail.affected_assets:
                finding_assets.add(asset)

        asset_ids = set(a.asset_id for a in report.technical.assets)

        # Assets in findings should exist in asset list
        missing_assets = finding_assets - asset_ids
        if missing_assets:
            issues.append(f"Assets referenced in findings but not in asset list: {missing_assets}")

        # Check severity consistency
        executive_severity = report.executive.summary.critical_findings
        technical_critical = sum(
            1 for f in report.technical.findings
            if f.finding.severity.value == "critical"
        )

        if executive_severity != technical_critical:
            issues.append(
                f"Executive summary critical count ({executive_severity}) "
                f"does not match technical findings ({technical_critical})"
            )

        return {
            "is_consistent": len(issues) == 0,
            "issues": issues,
        }
