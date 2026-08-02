"""Builder for Sentinel SIEM Reporting Engine.

Report builder.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.models.correlated_finding import CorrelatedFinding
from app.reporting.models.report import Report, ReportType, ReportMetadata
from app.reporting.models.executive_report import ExecutiveReport
from app.reporting.models.technical_report import TechnicalReport
from app.reporting.models.template import ReportTemplate

logger = structlog.get_logger()


class ReportBuilder:
    """Report builder.

    Builds report objects.

    Example:
        builder = ReportBuilder()
        report = builder.build(findings, ReportType.EXECUTIVE)
    """

    def __init__(self) -> None:
        """Initialize builder."""
        self._metadata: ReportMetadata | None = None
        self._template: ReportTemplate | None = None
        self._executive: ExecutiveReport | None = None
        self._technical: TechnicalReport | None = None
        self._sections: list[Any] = []

    def with_metadata(self, metadata: ReportMetadata) -> ReportBuilder:
        """Set metadata.

        Args:
            metadata: Report metadata.

        Returns:
            Self.
        """
        self._metadata = metadata
        return self

    def with_template(self, template: ReportTemplate) -> ReportBuilder:
        """Set template.

        Args:
            template: Report template.

        Returns:
            Self.
        """
        self._template = template
        return self

    def with_executive(self, executive: ExecutiveReport) -> ReportBuilder:
        """Set executive report.

        Args:
            executive: Executive report.

        Returns:
            Self.
        """
        self._executive = executive
        return self

    def with_technical(self, technical: TechnicalReport) -> ReportBuilder:
        """Set technical report.

        Args:
            technical: Technical report.

        Returns:
            Self.
        """
        self._technical = technical
        return self

    def with_sections(self, sections: list[Any]) -> ReportBuilder:
        """Set sections.

        Args:
            sections: Report sections.

        Returns:
            Self.
        """
        self._sections = sections
        return self

    def build(self) -> Report:
        """Build report.

        Returns:
            Built report.
        """
        return Report(
            metadata=self._metadata or ReportMetadata(),
            template=self._template or ReportTemplate(),
            sections=self._sections,
            executive=self._executive or ExecutiveReport(),
            technical=self._technical or TechnicalReport(),
        )

    def reset(self) -> ReportBuilder:
        """Reset builder.

        Returns:
            Self.
        """
        self._metadata = None
        self._template = None
        self._executive = None
        self._technical = None
        self._sections = []
        return self
