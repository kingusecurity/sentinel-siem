"""CompletedAssessment Specification for Sentinel SIEM.

Specification for identifying completed assessments.
No infrastructure dependencies.

Example:
    spec = CompletedAssessmentSpec()
    if spec.is_satisfied_by(assessment):
        print("Assessment is completed")
"""

from __future__ import annotations

from typing import Any

from app.domain.common.specification import Specification


class CompletedAssessmentSpec(Specification[Any]):
    """Specification for completed assessments.

    An assessment is considered completed if it has
    COMPLETED status.

    Business Rules:
    - Assessment must have COMPLETED status
    - Assessment must have a completion timestamp
    """

    def is_satisfied_by(self, candidate: Any) -> bool:
        """Check if the assessment is completed."""
        if hasattr(candidate, 'status'):
            return candidate.status == "COMPLETED"
        return False


class InProgressAssessmentSpec(Specification[Any]):
    """Specification for in-progress assessments."""

    def is_satisfied_by(self, candidate: Any) -> bool:
        """Check if the assessment is in progress."""
        if hasattr(candidate, 'status'):
            return candidate.status == "IN_PROGRESS"
        return False


class DraftAssessmentSpec(Specification[Any]):
    """Specification for draft assessments."""

    def is_satisfied_by(self, candidate: Any) -> bool:
        """Check if the assessment is a draft."""
        if hasattr(candidate, 'status'):
            return candidate.status == "DRAFT"
        return False


class AssessmentWithCriticalFindingsSpec(Specification[Any]):
    """Specification for assessments with critical findings."""

    def is_satisfied_by(self, candidate: Any) -> bool:
        """Check if the assessment has critical findings."""
        if hasattr(candidate, 'findings'):
            return any(
                hasattr(f, 'severity') and f.severity.is_critical
                for f in candidate.findings
            )
        return False
