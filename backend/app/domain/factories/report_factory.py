"""ReportFactory for Sentinel SIEM.

Factory for creating Report aggregates with proper initialization.
No infrastructure dependencies.

Example:
    factory = ReportFactory()
    report = factory.create(
        title="Q4 Security Report",
        report_type=ReportType.COMPLIANCE
    )
"""

from __future__ import annotations

from typing import Any

from app.domain.common.factory import Factory
from app.domain.common.identifier import Identifier
from app.domain.entities.report import Report, ReportId
from app.domain.value_objects.report_type import ReportType
from app.domain.services.report_generation import ReportGenerationService


class ReportFactory(Factory[Report]):
    """Factory for creating Report aggregates.

    Handles report type validation and content generation.

    Business Rules:
    - Report must have a title
    - Report type determines approval requirements
    - Content is generated based on assessment data
    """

    def __init__(self) -> None:
        """Initialize the factory."""
        self._generation_service = ReportGenerationService()

    def create(
        self,
        title: str,
        report_type: ReportType | None = None,
        assessment_id: Identifier | None = None,
        **kwargs: Any,
    ) -> Report:
        """Create a new report.

        Args:
            title: The report title.
            report_type: The report type.
            assessment_id: Optional assessment ID.

        Returns:
            A new Report instance.
        """
        return Report.create(
            title=title,
            report_type=report_type or ReportType.summary(),
            assessment_id=assessment_id,
        )

    def create_compliance(
        self,
        title: str,
        assessment_id: Identifier | None = None,
    ) -> Report:
        """Create a compliance report."""
        return self.create(
            title=title,
            report_type=ReportType.compliance(),
            assessment_id=assessment_id,
        )

    def create_executive(
        self,
        title: str,
        assessment_id: Identifier | None = None,
    ) -> Report:
        """Create an executive report."""
        return self.create(
            title=title,
            report_type=ReportType.executive(),
            assessment_id=assessment_id,
        )

    def create_technical(
        self,
        title: str,
        assessment_id: Identifier | None = None,
    ) -> Report:
        """Create a technical report."""
        return self.create(
            title=title,
            report_type=ReportType.technical(),
            assessment_id=assessment_id,
        )

    def generate_content(
        self,
        report: Report,
        assessment: Any,
        findings: list[Any],
        assets: list[Any] | None = None,
    ) -> dict[str, Any]:
        """Generate report content.

        Args:
            report: The report entity.
            assessment: The assessment data.
            findings: List of findings.
            assets: Optional list of assets.

        Returns:
            Generated report content.
        """
        summary = self._generation_service.generate_summary(
            assessment, findings, assets
        )

        return {
            "title": summary.title,
            "executive_summary": summary.executive_summary,
            "sections": [
                {"title": s.title, "content": s.content}
                for s in summary.sections
            ],
            "statistics": summary.statistics,
            "generated_at": summary.generated_at.isoformat(),
        }
