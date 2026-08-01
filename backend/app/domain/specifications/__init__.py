"""Domain specifications for Sentinel SIEM.

Specification Pattern implementations for complex business rules.
No infrastructure dependencies.

Specifications:
- ActiveAssetSpec: Identifies active assets
- CriticalFindingSpec: Identifies critical findings
- CompletedAssessmentSpec: Identifies completed assessments
"""

from app.domain.specifications.active_asset import ActiveAssetSpec
from app.domain.specifications.critical_finding import (
    CriticalFindingSpec,
    HighSeverityFindingSpec,
    OpenFindingSpec,
    ActionableFindingSpec,
)
from app.domain.specifications.completed_assessment import (
    CompletedAssessmentSpec,
    InProgressAssessmentSpec,
    DraftAssessmentSpec,
    AssessmentWithCriticalFindingsSpec,
)

__all__ = [
    "ActiveAssetSpec",
    "CriticalFindingSpec",
    "HighSeverityFindingSpec",
    "OpenFindingSpec",
    "ActionableFindingSpec",
    "CompletedAssessmentSpec",
    "InProgressAssessmentSpec",
    "DraftAssessmentSpec",
    "AssessmentWithCriticalFindingsSpec",
]
