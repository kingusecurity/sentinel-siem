"""JSON Export for Sentinel SIEM Reporting Engine.

JSON export handler.
"""

from __future__ import annotations

import json
from typing import Any

import structlog

from app.reporting.models.report import Report
from app.reporting.models.export import ExportConfig, ExportResult, ExportFormat

logger = structlog.get_logger()


class JSONExporter:
    """JSON exporter.

    Exports reports to JSON format.

    Example:
        exporter = JSONExporter()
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
        """Export report to JSON.

        Args:
            report: Report to export.
            config: Export configuration.

        Returns:
            Export result.
        """
        try:
            # Generate JSON content
            json_data = report.to_dict()
            json_content = json.dumps(json_data, indent=2, default=str)

            # Write to file
            output_path = config.output_path or f"report_{report.report_id}.json"
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(json_content)

            file_size = len(json_content.encode("utf-8"))

            return ExportResult(
                success=True,
                format=ExportFormat.JSON,
                file_path=output_path,
                file_size=file_size,
                metadata={"content_type": "application/json"},
            )

        except Exception as e:
            logger.error("json_export_error", error=str(e))
            return ExportResult(
                success=False,
                format=ExportFormat.JSON,
                metadata={"error": str(e)},
            )
