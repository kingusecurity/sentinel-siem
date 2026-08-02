"""Integrity Validator for Sentinel SIEM Correlation Engine.

Data integrity validation.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import structlog

from app.correlation.models.correlated_finding import CorrelatedFinding

logger = structlog.get_logger()


class IntegrityValidator:
    """Integrity validator.

    Validates data integrity of correlated findings.

    Example:
        validator = IntegrityValidator()
        checksum = validator.calculate_checksum(finding)
    """

    def calculate_checksum(self, finding: CorrelatedFinding) -> str:
        """Calculate checksum for finding.

        Args:
            finding: Finding.

        Returns:
            SHA-256 checksum.
        """
        # Create deterministic representation
        data = {
            "correlation_id": finding.correlation_id,
            "canonical_finding_ids": sorted(finding.canonical_finding_ids),
            "title": finding.title,
            "severity": finding.severity.value if finding.severity else None,
            "cve_ids": sorted(finding.cve_ids),
            "cwe_ids": sorted(finding.cwe_ids),
        }

        # Sort and serialize
        json_str = json.dumps(data, sort_keys=True, default=str)

        # Calculate hash
        return hashlib.sha256(json_str.encode()).hexdigest()

    def verify_integrity(
        self,
        finding: CorrelatedFinding,
        expected_checksum: str,
    ) -> dict[str, Any]:
        """Verify finding integrity.

        Args:
            finding: Finding to verify.
            expected_checksum: Expected checksum.

        Returns:
            Verification result.
        """
        actual_checksum = self.calculate_checksum(finding)
        is_valid = actual_checksum == expected_checksum

        return {
            "is_valid": is_valid,
            "actual_checksum": actual_checksum,
            "expected_checksum": expected_checksum,
        }

    def detect_tampering(
        self,
        finding: CorrelatedFinding,
        original_checksum: str,
    ) -> dict[str, Any]:
        """Detect tampering.

        Args:
            finding: Finding to check.
            original_checksum: Original checksum.

        Returns:
            Tampering detection result.
        """
        current_checksum = self.calculate_checksum(finding)
        is_tampered = current_checksum != original_checksum

        return {
            "is_tampered": is_tampered,
            "current_checksum": current_checksum,
            "original_checksum": original_checksum,
        }
