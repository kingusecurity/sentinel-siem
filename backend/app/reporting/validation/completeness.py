"""Completeness Validator for Sentinel SIEM Reporting Engine.

Report completeness validation.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.reporting.models.report import Report

logger = structlog.get_logger()


class CompletenessValidator:
    """Completeness validator.

    Validates report completeness.

    Example:
        validator = CompletenessValidator()
        result = validator.validate(report)
    """

    def __init__(self) -> None:
        """Initialize validator."""
        pass

    def validate(self, report: Report) -> dict[str, Any]:
        """Validate completeness.

        Args:
            report: Report to validate.

        Returns:
            Validation result.
        """
        checks = {}

        # Check executive summary
        checks["executive_summary"] = bool(report.executive.summary.overview)

        # Check findings
        checks["findings"] = bool(report.technical.findings)

        # Check assets
        checks["assets"] = bool(report.technical.assets)

        # Check timeline
        checks["timeline"] = bool(report.technical.timeline)

        # Calculate completeness
        total_checks = len(checks)
        passed_checks = sum(1 for v in checks.values() if v)
        completeness_score = (passed_checks / total_checks * 100) if total_checks > 0 else 0

        return {
            "completeness_score": completeness_score,
            "checks": checks,
            "is_complete": completeness_score >= 80,
        }
