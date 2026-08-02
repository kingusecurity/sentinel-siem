"""Trends Chart for Sentinel SIEM Reporting Engine.

Trend chart data.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.reporting.models.chart import ChartData, ChartDataset

logger = structlog.get_logger()


class TrendsChart:
    """Trends chart.

    Generates trend chart data.

    Example:
        chart = TrendsChart()
        data = chart.generate_risk_trend(trend_data)
    """

    def __init__(self) -> None:
        """Initialize chart."""
        pass

    def generate_risk_trend(
        self,
        periods: list[str],
        scores: list[float],
    ) -> ChartData:
        """Generate risk trend chart.

        Args:
            periods: Time periods.
            scores: Risk scores.

        Returns:
            Chart data.
        """
        dataset = ChartDataset(
            label="Risk Score",
            data=scores,
            color="#e74c3c",
        )

        return ChartData(
            chart_id="risk_trend",
            chart_type="line",
            title="Risk Score Trend",
            labels=periods,
            datasets=[dataset],
            options={
                "x_axis": "Period",
                "y_axis": "Risk Score",
                "min_y": 0,
                "max_y": 100,
            },
        )

    def generate_finding_trend(
        self,
        periods: list[str],
        counts: list[int],
    ) -> ChartData:
        """Generate finding trend chart.

        Args:
            periods: Time periods.
            counts: Finding counts.

        Returns:
            Chart data.
        """
        dataset = ChartDataset(
            label="Findings",
            data=[float(c) for c in counts],
            color="#3498db",
        )

        return ChartData(
            chart_id="finding_trend",
            chart_type="line",
            title="Finding Count Trend",
            labels=periods,
            datasets=[dataset],
            options={
                "x_axis": "Period",
                "y_axis": "Count",
            },
        )

    def generate_multi_trend(
        self,
        periods: list[str],
        series: dict[str, list[float]],
    ) -> ChartData:
        """Generate multi-series trend chart.

        Args:
            periods: Time periods.
            series: Series data.

        Returns:
            Chart data.
        """
        colors = ["#e74c3c", "#e67e22", "#f39c12", "#3498db", "#2ecc71"]
        datasets = []

        for i, (label, data) in enumerate(series.items()):
            color = colors[i % len(colors)]
            dataset = ChartDataset(
                label=label,
                data=data,
                color=color,
            )
            datasets.append(dataset)

        return ChartData(
            chart_id="multi_trend",
            chart_type="line",
            title="Multi-Series Trend",
            labels=periods,
            datasets=datasets,
            options={
                "x_axis": "Period",
                "y_axis": "Value",
                "show_legend": True,
            },
        )
