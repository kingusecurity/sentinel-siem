"""CSV Export for Sentinel SIEM Reporting Engine.

CSV export handler.
"""

from __future__ import annotations

import csv
import io
from typing import Any

import structlog

from app.reporting.models.report import Report
from app.reporting.models.export import ExportConfig, ExportResult, ExportFormat

logger = structlog.get_logger()


class CSVExporter:
    """CSV exporter.

    Exports reports to CSV format.

    Example:
        exporter = CSVExporter()
        result = await exporter.export(report, config)
    """

    def __init__(self) -> None:
        """Initialize exporter."""
        pass

    async def export(
        self,
        report: Report,
        config: ExportConfig,
    ) -> ExportResult:
        """Export report to CSV.

        Args:
            report: Report to export.
            config: Export configuration.

        Returns:
            Export result.
        """
        try:
            # Generate CSV content
            csv_content = self._generate_csv(report)

            # Write to file
            output_path = config.output_path or f"report_{report.report_id}.csv"
            with open(output_path, "w", newline="", encoding="utf-8") as f:
                f.write(csv_content)

            file_size = len(csv_content.encode("utf-8"))

            return ExportResult(
                success=True,
                format=ExportFormat.CSV,
                file_path=output_path,
                file_size=file_size,
                metadata={"content_type": "text/csv"},
            )

        except Exception as e:
            logger.error("csv_export_error", error=str(e))
            return ExportResult(
                success=False,
                format=ExportFormat.CSV,
                metadata={"error": str(e)},
            )

    def _generate_csv(self, report: Report) -> str:
        """Generate CSV content.

        Args:
            report: Report.

        Returns:
            CSV content.
        """
        output = io.StringIO()

        # Write findings
        if report.technical.findings:
            writer = csv.writer(output)

            # Header
            writer.writerow([
                "Finding ID",
                "Title",
                "Severity",
                "Confidence",
                "Description",
                "CVEs",
                "CWEs",
                "Affected Assets",
                "Affected Services",
                "Scanner Sources",
            ])

            # Data rows
            for detail in report.technical.findings:
                finding = detail.finding
                writer.writerow([
                    finding.correlation_id,
                    finding.title,
                    finding.severity.value,
                    f"{finding.confidence.score:.2f}",
                    finding.description,
                    "; ".join(finding.cve_ids),
                    "; ".join(finding.cwe_ids),
                    "; ".join(detail.affected_assets),
                    "; ".join(detail.affected_services),
                    "; ".join(finding.scanner_sources),
                ])

        return output.getvalue()
