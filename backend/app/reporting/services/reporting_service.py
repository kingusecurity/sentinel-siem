"""Reporting Service for Sentinel SIEM Reporting Engine.

Main reporting service.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.models.correlated_finding import CorrelatedFinding
from app.reporting.models.report import Report, ReportType, ReportMetadata
from app.reporting.models.template import ReportTemplate
from app.reporting.models.export import ExportConfig, ExportResult
from app.reporting.services.executive_service import ExecutiveService
from app.reporting.services.technical_service import TechnicalService
from app.reporting.services.export_service import ExportService
from app.reporting.services.evidence_service import EvidenceService

logger = structlog.get_logger()


class ReportingService:
    """Reporting service.

    Main service for generating reports.

    Example:
        service = ReportingService()
        report = await service.generate_report(findings, ReportType.EXECUTIVE)
        result = await service.export_report(report)
    """

    def __init__(
        self,
        executive_service: ExecutiveService | None = None,
        technical_service: TechnicalService | None = None,
        export_service: ExportService | None = None,
        evidence_service: EvidenceService | None = None,
    ) -> None:
        """Initialize service.

        Args:
            executive_service: Executive service.
            technical_service: Technical service.
            export_service: Export service.
            evidence_service: Evidence service.
        """
        self._executive_service = executive_service or ExecutiveService()
        self._technical_service = technical_service or TechnicalService()
        self._export_service = export_service or ExportService()
        self._evidence_service = evidence_service or EvidenceService()

    @property
    def executive_service(self) -> ExecutiveService:
        """Get executive service."""
        return self._executive_service

    @property
    def technical_service(self) -> TechnicalService:
        """Get technical service."""
        return self._technical_service

    @property
    def export_service(self) -> ExportService:
        """Get export service."""
        return self._export_service

    @property
    def evidence_service(self) -> EvidenceService:
        """Get evidence service."""
        return self._evidence_service

    async def generate_report(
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
            options: Generation options.

        Returns:
            Generated report.
        """
        options = options or {}

        # Create metadata
        metadata = ReportMetadata(
            title=options.get("title", f"{report_type.value.title()} Report"),
            report_type=report_type,
            organization=options.get("organization", ""),
        )

        # Generate based on type
        if report_type == ReportType.EXECUTIVE:
            report = await self._generate_executive_report(
                correlated_findings or [],
                metadata,
                template,
                options,
            )
        elif report_type == ReportType.TECHNICAL:
            report = await self._generate_technical_report(
                correlated_findings or [],
                metadata,
                template,
                options,
            )
        else:
            report = await self._generate_generic_report(
                findings or [],
                correlated_findings or [],
                metadata,
                template,
                options,
            )

        logger.info(
            "report_generated",
            report_id=report.report_id,
            report_type=report_type.value,
        )

        return report

    async def export_report(
        self,
        report: Report,
        config: ExportConfig | None = None,
    ) -> ExportResult:
        """Export report.

        Args:
            report: Report to export.
            config: Export configuration.

        Returns:
            Export result.
        """
        return await self._export_service.export(report, config)

    async def _generate_executive_report(
        self,
        correlated_findings: list[CorrelatedFinding],
        metadata: ReportMetadata,
        template: ReportTemplate | None,
        options: dict[str, Any],
    ) -> Report:
        """Generate executive report.

        Args:
            correlated_findings: Correlated findings.
            metadata: Report metadata.
            template: Report template.
            options: Options.

        Returns:
            Executive report.
        """
        executive = await self._executive_service.generate_executive_summary(
            correlated_findings,
            options,
        )

        return Report(
            metadata=metadata,
            template=template or ReportTemplate(),
            executive=executive,
        )

    async def _generate_technical_report(
        self,
        correlated_findings: list[CorrelatedFinding],
        metadata: ReportMetadata,
        template: ReportTemplate | None,
        options: dict[str, Any],
    ) -> Report:
        """Generate technical report.

        Args:
            correlated_findings: Correlated findings.
            metadata: Report metadata.
            template: Report template.
            options: Options.

        Returns:
            Technical report.
        """
        technical = await self._technical_service.generate_technical_report(
            correlated_findings,
            options,
        )

        return Report(
            metadata=metadata,
            template=template or ReportTemplate(),
            technical=technical,
        )

    async def _generate_generic_report(
        self,
        findings: list[CanonicalFinding],
        correlated_findings: list[CorrelatedFinding],
        metadata: ReportMetadata,
        template: ReportTemplate | None,
        options: dict[str, Any],
    ) -> Report:
        """Generate generic report.

        Args:
            findings: Canonical findings.
            correlated_findings: Correlated findings.
            metadata: Report metadata.
            template: Report template.
            options: Options.

        Returns:
            Generic report.
        """
        # Create evidence section
        evidence_section = self._evidence_service.create_evidence_section(findings)

        return Report(
            metadata=metadata,
            template=template or ReportTemplate(),
        )
