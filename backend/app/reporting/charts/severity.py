"""Severity Chart for Sentinel SIEM Reporting Engine.

Severity distribution chart data.
"""

from __future__ import annotations

from typing import Any
from collections import defaultdict

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.correlation.models.correlated_finding import CorrelatedFinding
from app.reporting.models.chart import ChartData, ChartDataset

logger = structlog.get_logger()


class SeverityChart:
    """Severity chart.

    Generates severity distribution chart data.

    Example:
        chart = SeverityChart()
        data = chart.generate(findings)
    """

    SEVERITY_COLORS = {
        "critical": "#e74c3c",
        "high": "#e67e22",
        "medium": "#f39c12",
        "low": "#3498db",
        "informational": "#95a5a6",
        "unknown": "#bdc3c7",
    }

    def __init__(self) -> None:
        """Initialize chart."""
        pass

    def generate(
        self,
        findings: list[CanonicalFinding] | list[CorrelatedFinding],
    ) -> ChartData:
        """Generate severity chart data.

        Args:
            findings: Findings.

        Returns:
            Chart data.
        """
        # Count by severity
        counts: dict[str, int] = defaultdict(int)
        for finding in findings:
            counts[finding.severity.value] += 1

        # Create chart data
        labels = list(counts.keys())
        data = [counts[label] for label in labels]
        colors = [self.SEVERITY_COLORS.get(label, "#bdc3c7") for label in labels]

        dataset = ChartDataset(
            label="Findings",
            data=data,
            color="#3498db",
        )

        return ChartData(
            chart_id="severity_distribution",
            chart_type="pie",
            title="Severity Distribution",
            labels=labels,
            datasets=[dataset],
            options={
                "colors": colors,
                "show_legend": True,
            },
        )

    def generate_bar(
        self,
        findings: list[CanonicalFinding] | list[CorrelatedFinding],
    ) -> ChartData:
        """Generate bar chart data.

        Args:
            findings: Findings.

        Returns:
            Chart data.
        """
        counts: dict[str, int] = defaultdict(int)
        for finding in findings:
            counts[finding.severity.value] += 1

        labels = ["Critical", "High", "Medium", "Low", "Informational"]
        data = [counts.get(l.lower(), 0) for l in labels]
        colors = [self.SEVERITY_COLORS.get(l.lower(), "#bdc3c7") for l in labels]

        dataset = ChartDataset(
            label="Findings",
            data=data,
            color="#3498db",
        )

        return ChartData(
            chart_id="severity_bar",
            chart_type="bar",
            title="Findings by Severity",
            labels=labels,
            datasets=[dataset],
            options={
                "colors": colors,
                "x_axis": "Severity",
                "y_axis": "Count",
            },
        )
