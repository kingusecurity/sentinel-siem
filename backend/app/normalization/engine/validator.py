"""Validator for Sentinel SIEM.

Finding validation engine.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity

logger = structlog.get_logger()


class FindingValidator:
    """Finding validator.

    Validates normalized findings.

    Example:
        validator = FindingValidator()
        result = validator.validate(finding)
    """

    REQUIRED_FIELDS = [
        "finding_id",
        "scanner_id",
        "title",
        "severity",
    ]

    def validate(self, finding: CanonicalFinding) -> dict[str, Any]:
        """Validate finding.

        Args:
            finding: Finding to validate.

        Returns:
            Validation result.
        """
        errors = []
        warnings = []

        # Check required fields
        for field in self.REQUIRED_FIELDS:
            value = getattr(finding, field, None)
            if value is None or value == "":
                errors.append(f"Missing required field: {field}")

        # Check severity
        if finding.severity not in Severity:
            errors.append(f"Invalid severity: {finding.severity}")

        # Check confidence
        if finding.confidence is None:
            warnings.append("Missing confidence level")

        # Check evidence
        if not finding.evidence:
            warnings.append("No evidence provided")

        is_valid = len(errors) == 0

        return {
            "is_valid": is_valid,
            "errors": errors,
            "warnings": warnings,
        }

    def validate_batch(
        self,
        findings: list[CanonicalFinding],
    ) -> dict[str, Any]:
        """Validate batch of findings.

        Args:
            findings: List of findings to validate.

        Returns:
            Batch validation result.
        """
        results = []
        valid_count = 0
        invalid_count = 0

        for finding in findings:
            result = self.validate(finding)
            results.append({
                "finding_id": finding.finding_id,
                **result,
            })
            if result["is_valid"]:
                valid_count += 1
            else:
                invalid_count += 1

        return {
            "total": len(findings),
            "valid": valid_count,
            "invalid": invalid_count,
            "results": results,
        }
