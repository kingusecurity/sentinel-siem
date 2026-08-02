"""Compliance Chart for Sentinel SIEM Reporting Engine.

Compliance chart data.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.reporting.models.chart import ChartData, ChartDataset

logger = structlog.get_logger()


class ComplianceChart:
    """Compliance chart.

    Generates compliance chart data.

    Example:
        chart = ComplianceChart()
        data = chart.generate_compliance_status(compliance_data)
    """

    def __init__(self) -> None:
        """Initialize chart."""
        pass

    def generate_compliance_status(
        self,
        frameworks: dict[str, dict[str, Any]],
    ) -> ChartData:
        """Generate compliance status chart.

        Args:
            frameworks: Framework compliance data.

        Returns:
            Chart data.
        """
        labels = list(frameworks.keys())
        compliant = [frameworks[f].get("compliant", 0) for f in labels]
        non_compliant = [frameworks[f].get("non_compliant", 0) for f in labels]

        compliant_dataset = ChartDataset(
            label="Compliant",
            data=compliant,
            color="#2ecc71",
        )

        non_compliant_dataset = ChartDataset(
            label="Non-Compliant",
            data=non_compliant,
            color="#e74c3c",
        )

        return ChartData(
            chart_id="compliance_status",
            chart_type="bar",
            title="Compliance Status by Framework",
            labels=labels,
            datasets=[compliant_dataset, non_compliant_dataset],
            options={
                "stacked": True,
                "x_axis": "Framework",
                "y_axis": "Controls",
            },
        )

    def generate_compliance_percentage(
        self,
        frameworks: dict[str, float],
    ) -> ChartData:
        """Generate compliance percentage chart.

        Args:
            frameworks: Framework compliance percentages.

        Returns:
            Chart data.
        """
        labels = list(frameworks.keys())
        data = [frameworks[f] for f in labels]

        colors = []
        for value in data:
            if value >= 90:
                colors.append("#2ecc71")
            elif value >= 70:
                colors.append("#f39c12")
            else:
                colors.append("#e74c3c")

        dataset = ChartDataset(
            label="Compliance %",
            data=data,
            color="#3498db",
        )

        return ChartData(
            chart_id="compliance_percentage",
            chart_type="bar",
            title="Compliance Percentage by Framework",
            labels=labels,
            datasets=[dataset],
            options={
                "colors": colors,
                "y_axis": "Percentage",
                "max_y": 100,
            },
        )
