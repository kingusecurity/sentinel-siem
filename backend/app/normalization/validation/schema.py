"""Schema Validator for Sentinel SIEM.

Schema-based validation for normalized findings.
"""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field, validator

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.normalization.canonical.confidence import Confidence

logger = structlog.get_logger()


class FindingSchema(BaseModel):
    """Finding schema for validation."""

    finding_id: str = Field(..., min_length=1)
    scanner_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    severity: Severity
    confidence: Confidence | None = None
    description: str | None = None
    category: str | None = None
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    references: list[dict[str, Any]] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    cvss_score: float | None = None
    affected_port: int | None = None
    protocol: str | None = None
    tags: list[str] = Field(default_factory=list)

    @validator("cvss_score")
    def validate_cvss_score(cls, v: float | None) -> float | None:
        """Validate CVSS score range."""
        if v is not None and (v < 0 or v > 10):
            raise ValueError("CVSS score must be between 0 and 10")
        return v

    @validator("affected_port")
    def validate_port(cls, v: int | None) -> int | None:
        """Validate port range."""
        if v is not None and (v < 0 or v > 65535):
            raise ValueError("Port must be between 0 and 65535")
        return v


class SchemaValidator:
    """Schema validator.

    Validates findings against schema.

    Example:
        validator = SchemaValidator()
        result = validator.validate(finding)
    """

    def validate(self, finding: CanonicalFinding) -> dict[str, Any]:
        """Validate finding against schema.

        Args:
            finding: Finding to validate.

        Returns:
            Validation result.
        """
        errors = []
        warnings = []

        try:
            # Convert to dict for validation
            finding_dict = {
                "finding_id": finding.finding_id,
                "scanner_id": finding.scanner_id,
                "title": finding.title,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "description": finding.description,
                "category": finding.category,
                "evidence": [
                    {
                        "evidence_type": e.evidence_type,
                        "description": e.description,
                        "source": e.source,
                    }
                    for e in (finding.evidence or [])
                ],
                "references": [
                    {
                        "reference_type": r.reference_type,
                        "value": r.value,
                    }
                    for r in (finding.references or [])
                ],
                "cve_ids": finding.cve_ids or [],
                "cwe_ids": finding.cwe_ids or [],
                "cvss_score": finding.cvss_score,
                "affected_port": finding.affected_port,
                "protocol": finding.protocol,
                "tags": finding.tags or [],
            }

            # Validate with Pydantic
            FindingSchema(**finding_dict)

        except Exception as e:
            errors.append(str(e))

        # Additional checks
        if finding.cvss_score is not None:
            if finding.cvss_score < 0 or finding.cvss_score > 10:
                errors.append("CVSS score out of range")

        if finding.affected_port is not None:
            if finding.affected_port < 0 or finding.affected_port > 65535:
                errors.append("Port number out of range")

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
