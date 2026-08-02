"""Result Model for Sentinel SIEM.

Scanner execution results.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ResultStatus(str, Enum):
    """Result status."""

    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


class FindingSeverity(str, Enum):
    """Finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"


class Finding(BaseModel):
    """Individual finding."""

    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    title: str
    description: str = ""
    severity: FindingSeverity = FindingSeverity.UNKNOWN
    category: str = ""
    target: str = ""
    port: int | None = None
    protocol: str | None = None
    service: str | None = None
    evidence: str = ""
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cve_id: str | None = None
    cwe_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "category": self.category,
            "target": self.target,
            "port": self.port,
            "protocol": self.protocol,
            "service": self.service,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "references": self.references,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "cve_id": self.cve_id,
            "cwe_id": self.cwe_id,
            "metadata": self.metadata,
            "detected_at": self.detected_at.isoformat(),
        }


class ScannerResult(BaseModel):
    """Scanner execution result."""

    result_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    execution_id: str
    scanner_id: str
    status: ResultStatus = ResultStatus.SUCCESS
    findings: list[Finding] = Field(default_factory=list)
    raw_output: dict[str, Any] | None = None
    summary: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    duration_seconds: float | None = None
    target_results: list[TargetResult] = Field(default_factory=list)

    @property
    def finding_count(self) -> int:
        """Get finding count."""
        return len(self.findings)

    @property
    def findings_by_severity(self) -> dict[str, int]:
        """Get findings grouped by severity."""
        counts: dict[str, int] = {}
        for finding in self.findings:
            severity = finding.severity.value
            counts[severity] = counts.get(severity, 0) + 1
        return counts

    @property
    def has_critical(self) -> bool:
        """Check if has critical findings."""
        return any(f.severity == FindingSeverity.CRITICAL for f in self.findings)

    def add_finding(self, finding: Finding) -> None:
        """Add finding.

        Args:
            finding: Finding to add.
        """
        self.findings.append(finding)

    def merge(self, other: ScannerResult) -> None:
        """Merge another result.

        Args:
            other: Other result.
        """
        self.findings.extend(other.findings)
        if other.raw_output:
            if self.raw_output is None:
                self.raw_output = {}
            self.raw_output.update(other.raw_output)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "result_id": self.result_id,
            "execution_id": self.execution_id,
            "scanner_id": self.scanner_id,
            "status": self.status.value,
            "findings": [f.to_dict() for f in self.findings],
            "finding_count": self.finding_count,
            "findings_by_severity": self.findings_by_severity,
            "has_critical": self.has_critical,
            "raw_output": self.raw_output,
            "summary": self.summary,
            "metadata": self.metadata,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "duration_seconds": self.duration_seconds,
            "target_results": [tr.model_dump() for tr in self.target_results],
        }


class TargetResult(BaseModel):
    """Per-target result."""

    target_id: str
    target_address: str
    status: ResultStatus = ResultStatus.SUCCESS
    findings: list[Finding] = Field(default_factory=list)
    raw_output: dict[str, Any] | None = None
    duration_seconds: float | None = None
    error: str | None = None

    @property
    def finding_count(self) -> int:
        """Get finding count."""
        return len(self.findings)
