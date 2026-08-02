"""Generator for Sentinel SIEM Reporting Engine.

Report generation engine.
"""

from __future__ import annotations

from typing import Any
import time

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.models.correlated_finding import CorrelatedFinding
from app.reporting.models.report import Report, ReportType, ReportMetadata
from app.reporting.models.template import ReportTemplate
from app.reporting.models.export import ExportConfig, ExportResult
from app.reporting.engine.builder import ReportBuilder
from app.reporting.engine.aggregator import DataAggregator
from app.reporting.engine.formatter import ReportFormatter
from app.reporting.engine.renderer import ReportRenderer
from app.reporting.services.reporting_service import ReportingService

logger = structlog.get_logger()


class ReportGenerator:
    """Report generator.

    Main engine for generating reports.

    Example:
        generator = ReportGenerator()
        report = await generator.generate(findings, ReportType.EXECUTIVE)
        result = await generator.generate_and_export(findings, ReportType.PDF)
    """

    def __init__(
        self,
        reporting_service: ReportingService | None = None,
        aggregator: DataAggregator | None = None,
        formatter: ReportFormatter | None = None,
        renderer: ReportRenderer | None = None,
    ) -> None:
        """Initialize generator.

        Args:
            reporting_service: Reporting service.
            aggregator: Data aggregator.
            formatter: Report formatter.
            renderer: Report renderer.
        """
        self._service = reporting_service or ReportingService()
        self._aggregator = aggregator or DataAggregator()
        self._formatter = formatter or ReportFormatter()
        self._renderer = renderer or ReportRenderer()

    @property
    def service(self) -> ReportingService:
        """Get reporting service."""
        return self._service

    async def generate(
        self,
        findings: list[CanonicalFinding] | None = None,
        correlated_findings: list[CorrelatedFinding] | None = None,
        report_type: ReportType = ReportType.TECHNICAL,
        template: ReportTemplate | None = None,
        options: dict[str, Any] | None = None,
    ) -> Report:
        """Generate report.

        Args:
            findings: Canonical findings.
            correlated_findings: Correlated findings.
            report_type: Report type.
            template: Report template.
            options: Options.

        Returns:
            Generated report.
        """
        start_time = time.time()

        logger.info(
            "report_generation_started",
            report_type=report_type.value,
            finding_count=len(findings) if findings else 0,
            correlated_count=len(correlated_findings) if correlated_findings else 0,
        )

        # Generate report using service
        report = await self._service.generate_report(
            findings=findings,
            correlated_findings=correlated_findings,
            report_type=report_type,
            template=template,
            options=options,
        )

        # Format report
        report = self._formatter.format(report)

        elapsed = time.time() - start_time

        logger.info(
            "report_generation_complete",
            report_id=report.report_id,
            elapsed_ms=elapsed * 1000,
        )

        return report

    async def generate_and_export(
        self,
        findings: list[CanonicalFinding] | None = None,
        correlated_findings: list[CorrelatedFinding] | None = None,
        report_type: ReportType = ReportType.TECHNICAL,
        export_config: ExportConfig | None = None,
        options: dict[str, Any] | None = None,
    ) -> tuple[Report, ExportResult]:
        """Generate and export report.

        Args:
            findings: Canonical findings.
            correlated_findings: Correlated findings.
            report_type: Report type.
            export_config: Export configuration.
            options: Options.

        Returns:
            Tuple of report and export result.
        """
        # Generate report
        report = await self.generate(
            findings=findings,
            correlated_findings=correlated_findings,
            report_type=report_type,
            options=options,
        )

        # Export report
        result = await self._service.export_report(report, export_config)

        return report, result
