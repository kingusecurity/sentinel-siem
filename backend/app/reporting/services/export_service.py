"""Export Service for Sentinel SIEM Reporting Engine.

Export format handling service.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.reporting.models.report import Report
from app.reporting.models.export import ExportFormat, ExportConfig, ExportResult

logger = structlog.get_logger()


class ExportService:
    """Export service.

    Handles report export to various formats.

    Example:
        service = ExportService()
        result = await service.export(report, config)
    """

    def __init__(self) -> None:
        """Initialize service."""
        self._handlers: dict[ExportFormat, Any] = {}

    def register_handler(
        self,
        format: ExportFormat,
        handler: Any,
    ) -> None:
        """Register export handler.

        Args:
            format: Export format.
            handler: Export handler.
        """
        self._handlers[format] = handler

    async def export(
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
        if config is None:
            config = ExportConfig(
                format=ExportFormat.PDF,
                output_path=f"report_{report.report_id}.pdf",
            )

        handler = self._handlers.get(config.format)
        if handler is None:
            return ExportResult(
                success=False,
                format=config.format,
                metadata={"error": f"No handler for format: {config.format.value}"},
            )

        try:
            result = await handler.export(report, config)
            logger.info(
                "export_complete",
                report_id=report.report_id,
                format=config.format.value,
                file_path=result.file_path,
            )
            return result
        except Exception as e:
            logger.error(
                "export_failed",
                report_id=report.report_id,
                format=config.format.value,
                error=str(e),
            )
            return ExportResult(
                success=False,
                format=config.format,
                metadata={"error": str(e)},
            )

    def get_supported_formats(self) -> list[ExportFormat]:
        """Get supported export formats.

        Returns:
            List of supported formats.
        """
        return list(self._handlers.keys())
