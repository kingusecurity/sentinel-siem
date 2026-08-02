"""Validator for Sentinel SIEM Correlation Engine.

Finding validation engine.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.correlation.models.correlated_finding import CorrelatedFinding
from app.correlation.models.confidence import ConfidenceScore

logger = structlog.get_logger()


class CorrelationValidator:
    """Correlation validator.

    Validates correlated findings.

    Example:
        validator = CorrelationValidator()
        result = validator.validate(finding)
    """

    REQUIRED_FIELDS = [
        "correlation_id",
        "title",
        "severity",
        "canonical_finding_ids",
    ]

    def validate(self, finding: CorrelatedFinding) -> dict[str, Any]:
        """Validate correlated finding.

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

        # Check canonical finding IDs
        if not finding.canonical_finding_ids:
            errors.append("No canonical finding IDs")

        # Check severity
        if finding.severity is None:
            warnings.append("Missing severity")

        # Check confidence
        if finding.confidence is None:
            warnings.append("Missing confidence")

        # Check evidence
        if not finding.evidence_bundle.has_evidence:
            warnings.append("No evidence provided")

        # Check scanner sources
        if not finding.scanner_sources:
            warnings.append("No scanner sources")

        is_valid = len(errors) == 0

        return {
            "is_valid": is_valid,
            "errors": errors,
            "warnings": warnings,
        }

    def validate_batch(
        self,
        findings: list[CorrelatedFinding],
    ) -> dict[str, Any]:
        """Validate batch of findings.

        Args:
            findings: List of findings.

        Returns:
            Batch validation result.
        """
        results = []
        valid_count = 0
        invalid_count = 0

        for finding in findings:
            result = self.validate(finding)
            results.append({
                "correlation_id": finding.correlation_id,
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
