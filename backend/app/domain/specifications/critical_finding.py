"""CriticalFinding Specification for Sentinel SIEM.

Specification for identifying critical findings.
No infrastructure dependencies.

Example:
    spec = CriticalFindingSpec()
    if spec.is_satisfied_by(finding):
        print("Finding is critical")
"""

from __future__ import annotations

from typing import Any

from app.domain.common.specification import Specification
from app.domain.value_objects.severity import Severity
from app.domain.value_objects.finding_status import FindingStatus


class CriticalFindingSpec(Specification[Any]):
    """Specification for critical findings.

    A finding is considered critical if it has critical
    severity and is not in a terminal state.

    Business Rules:
    - Finding must have CRITICAL severity
    - Finding must be actionable (not resolved/accepted/false positive)
    """

    def is_satisfied_by(self, candidate: Any) -> bool:
        """Check if the finding is critical."""
        # Check severity
        if hasattr(candidate, 'severity'):
            if not candidate.severity.is_critical:
                return False
        else:
            return False

        # Check status - must be actionable
        if hasattr(candidate, 'status'):
            if candidate.status.is_terminal:
                return False

        return True


class HighSeverityFindingSpec(Specification[Any]):
    """Specification for high-severity findings."""

    def is_satisfied_by(self, candidate: Any) -> bool:
        """Check if the finding is high severity."""
        if hasattr(candidate, 'severity'):
            return candidate.severity.is_high and not candidate.status.is_terminal
        return False


class OpenFindingSpec(Specification[Any]):
    """Specification for open findings."""

    def is_satisfied_by(self, candidate: Any) -> bool:
        """Check if the finding is open."""
        if hasattr(candidate, 'status'):
            return candidate.status.is_open
        return False


class ActionableFindingSpec(Specification[Any]):
    """Specification for actionable findings."""

    def is_satisfied_by(self, candidate: Any) -> bool:
        """Check if the finding requires action."""
        if hasattr(candidate, 'status'):
            return candidate.status.is_actionable
        return False
