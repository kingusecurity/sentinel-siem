"""Integrity Validator for Sentinel SIEM.

Data integrity validation for normalized findings.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import structlog

from app.normalization.canonical.finding import CanonicalFinding

logger = structlog.get_logger()


class IntegrityValidator:
    """Integrity validator.

    Validates data integrity of findings.

    Example:
        validator = IntegrityValidator()
        checksum = validator.calculate_checksum(finding)
    """

    def calculate_checksum(self, finding: CanonicalFinding) -> str:
        """Calculate checksum for finding.

        Args:
            finding: Finding.

        Returns:
            SHA-256 checksum.
        """
        # Create deterministic representation
        data = {
            "finding_id": finding.finding_id,
            "scanner_id": finding.scanner_id,
            "title": finding.title,
            "severity": finding.severity.value if finding.severity else None,
            "description": finding.description,
            "category": finding.category,
        }

        # Sort and serialize
        json_str = json.dumps(data, sort_keys=True, default=str)

        # Calculate hash
        return hashlib.sha256(json_str.encode()).hexdigest()

    def verify_integrity(
        self,
        finding: CanonicalFinding,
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
        finding: CanonicalFinding,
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
            "tampering_detected": is_tampered,
        }

    def batch_verify(
        self,
        findings: list[CanonicalFinding],
        checksums: dict[str, str],
    ) -> dict[str, Any]:
        """Batch verify findings.

        Args:
            findings: List of findings.
            checksums: Mapping of finding IDs to checksums.

        Returns:
            Batch verification result.
        """
        results = []
        valid_count = 0
        invalid_count = 0

        for finding in findings:
            expected = checksums.get(finding.finding_id)
            if expected:
                result = self.verify_integrity(finding, expected)
                result["finding_id"] = finding.finding_id
                results.append(result)
                if result["is_valid"]:
                    valid_count += 1
                else:
                    invalid_count += 1

        return {
            "total": len(findings),
            "verified": valid_count,
            "tampered": invalid_count,
            "results": results,
        }
