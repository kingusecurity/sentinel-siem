"""Metrics Collector for Sentinel SIEM Reporting Engine.

Metrics collection for reporting activities.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import structlog

logger = structlog.get_logger()


class ReportingMetrics:
    """Reporting metrics collector.

    Collects and reports reporting metrics.

    Example:
        metrics = ReportingMetrics()
        metrics.record_generation("executive", 500.0, 15)
        stats = metrics.get_statistics()
    """

    def __init__(self) -> None:
        """Initialize metrics."""
        self._generations: list[dict[str, Any]] = []
        self._exports: list[dict[str, Any]] = []
        self._template_usage: dict[str, int] = {}
        self._format_usage: dict[str, int] = {}

    def record_generation(
        self,
        report_type: str,
        duration_ms: float,
        page_count: int,
        finding_count: int = 0,
    ) -> None:
        """Record report generation.

        Args:
            report_type: Report type.
            duration_ms: Duration in milliseconds.
            page_count: Page count.
            finding_count: Finding count.
        """
        self._generations.append({
            "timestamp": datetime.utcnow().isoformat(),
            "report_type": report_type,
            "duration_ms": duration_ms,
            "page_count": page_count,
            "finding_count": finding_count,
        })

    def record_export(
        self,
        report_type: str,
        export_format: str,
        file_size: int,
        duration_ms: float,
    ) -> None:
        """Record report export.

        Args:
            report_type: Report type.
            export_format: Export format.
            file_size: File size in bytes.
            duration_ms: Duration in milliseconds.
        """
        self._exports.append({
            "timestamp": datetime.utcnow().isoformat(),
            "report_type": report_type,
            "export_format": export_format,
            "file_size": file_size,
            "duration_ms": duration_ms,
        })

        # Update format usage
        self._format_usage[export_format] = self._format_usage.get(export_format, 0) + 1

    def record_template_usage(self, template_id: str) -> None:
        """Record template usage.

        Args:
            template_id: Template identifier.
        """
        self._template_usage[template_id] = self._template_usage.get(template_id, 0) + 1

    def get_statistics(self) -> dict[str, Any]:
        """Get metrics statistics.

        Returns:
            Statistics.
        """
        total_generations = len(self._generations)
        total_exports = len(self._exports)

        avg_generation_time = 0.0
        if self._generations:
            avg_generation_time = sum(g["duration_ms"] for g in self._generations) / total_generations

        avg_export_time = 0.0
        if self._exports:
            avg_export_time = sum(e["duration_ms"] for e in self._exports) / total_exports

        total_pages = sum(g["page_count"] for g in self._generations)
        total_file_size = sum(e["file_size"] for e in self._exports)

        return {
            "total_generations": total_generations,
            "total_exports": total_exports,
            "average_generation_time_ms": avg_generation_time,
            "average_export_time_ms": avg_export_time,
            "total_pages": total_pages,
            "total_file_size": total_file_size,
            "template_usage": self._template_usage.copy(),
            "format_usage": self._format_usage.copy(),
        }

    def clear(self) -> None:
        """Clear metrics."""
        self._generations.clear()
        self._exports.clear()
        self._template_usage.clear()
        self._format_usage.clear()
