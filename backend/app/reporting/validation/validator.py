"""Validator for Sentinel SIEM Reporting Engine.

Report validation.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.reporting.models.report import Report

logger = structlog.get_logger()


class ReportValidator:
    """Report validator.

    Validates reports.

    Example:
        validator = ReportValidator()
        result = validator.validate(report)
    """

    def __init__(self) -> None:
        """Initialize validator."""
        self._required_sections = [
            "metadata",
            "title",
        ]

    def validate(self, report: Report) -> dict[str, Any]:
        """Validate report.

        Args:
            report: Report to validate.

        Returns:
            Validation result.
        """
        errors = []
        warnings = []

        # Check metadata
        if not report.metadata.report_id:
            errors.append("Missing report ID")
        if not report.metadata.title:
            errors.append("Missing report title")

        # Check content
        has_executive = bool(report.executive.summary.overview)
        has_technical = bool(report.technical.findings)

        if not has_executive and not has_technical:
            warnings.append("Report has no content")

        # Check for findings references
        if report.technical.findings:
            for finding in report.technical.findings:
                if not finding.finding.correlation_id:
                    warnings.append(f"Finding missing correlation ID")

        is_valid = len(errors) == 0

        return {
            "is_valid": is_valid,
            "errors": errors,
            "warnings": warnings,
        }

    def validate_batch(
        self,
        reports: list[Report],
    ) -> dict[str, Any]:
        """Validate batch of reports.

        Args:
            reports: Reports to validate.

        Returns:
            Batch validation result.
        """
        results = []
        valid_count = 0
        invalid_count = 0

        for report in reports:
            result = self.validate(report)
            results.append({
                "report_id": report.report_id,
                **result,
            })
            if result["is_valid"]:
                valid_count += 1
            else:
                invalid_count += 1

        return {
            "total": len(reports),
            "valid": valid_count,
            "invalid": invalid_count,
            "results": results,
        }
