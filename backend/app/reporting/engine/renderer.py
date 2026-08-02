"""Renderer for Sentinel SIEM Reporting Engine.

Report rendering.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.reporting.models.report import Report
from app.reporting.models.template import ReportTemplate

logger = structlog.get_logger()


class ReportRenderer:
    """Report renderer.

    Renders report to output format.

    Example:
        renderer = ReportRenderer()
        output = renderer.render(report)
    """

    def __init__(self) -> None:
        """Initialize renderer."""
        self._renderers: dict[str, Any] = {}

    def register_renderer(
        self,
        format: str,
        renderer: Any,
    ) -> None:
        """Register renderer.

        Args:
            format: Output format.
            renderer: Renderer.
        """
        self._renderers[format] = renderer

    def render(
        self,
        report: Report,
        format: str = "html",
    ) -> str:
        """Render report.

        Args:
            report: Report to render.
            format: Output format.

        Returns:
            Rendered output.
        """
        renderer = self._renderers.get(format)
        if renderer is None:
            # Default to basic rendering
            return self._basic_render(report)

        try:
            return renderer.render(report)
        except Exception as e:
            logger.error(
                "render_error",
                format=format,
                error=str(e),
            )
            return self._basic_render(report)

    def _basic_render(self, report: Report) -> str:
        """Basic rendering.

        Args:
            report: Report to render.

        Returns:
            Basic rendered output.
        """
        parts = []

        # Add title
        parts.append(f"# {report.title}")
        parts.append("")

        # Add metadata
        parts.append(f"**Report ID:** {report.report_id}")
        parts.append(f"**Organization:** {report.metadata.organization}")
        parts.append(f"**Generated:** {report.metadata.created_at.strftime('%Y-%m-%d %H:%M:%S')}")
        parts.append("")

        # Add executive summary if available
        if report.executive.summary.overview:
            parts.append("## Executive Summary")
            parts.append(report.executive.summary.overview)
            parts.append("")

        # Add technical findings if available
        if report.technical.findings:
            parts.append("## Technical Findings")
            for finding in report.technical.findings:
                parts.append(f"### {finding.finding.title}")
                parts.append(f"**Severity:** {finding.finding.severity.value}")
                parts.append(f"**Confidence:** {finding.finding.confidence.score:.2f}")
                parts.append("")

        return "\n".join(parts)
