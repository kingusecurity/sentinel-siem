"""Domain events for Sentinel SIEM.

Immutable events representing something that happened in the domain.
Events are used for side effects and inter-aggregate communication.

No infrastructure dependencies.
"""

from app.domain.events.assessment_created import AssessmentCreated
from app.domain.events.assessment_completed import AssessmentCompleted
from app.domain.events.finding_discovered import FindingDiscovered
from app.domain.events.finding_resolved import FindingResolved
from app.domain.events.report_generated import ReportGenerated
from app.domain.events.plugin_loaded import PluginLoaded

__all__ = [
    "AssessmentCreated",
    "AssessmentCompleted",
    "FindingDiscovered",
    "FindingResolved",
    "ReportGenerated",
    "PluginLoaded",
]
