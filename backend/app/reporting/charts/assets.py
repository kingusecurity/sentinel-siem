"""Assets Chart for Sentinel SIEM Reporting Engine.

Asset distribution chart data.
"""

from __future__ import annotations

from typing import Any
from collections import defaultdict

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.models.correlated_finding import CorrelatedFinding
from app.reporting.models.chart import ChartData, ChartDataset

logger = structlog.get_logger()


class AssetsChart:
    """Assets chart.

    Generates asset distribution chart data.

    Example:
        chart = AssetsChart()
        data = chart.generate(findings)
    """

    def __init__(self) -> None:
        """Initialize chart."""
        pass

    def generate(
        self,
        findings: list[CanonicalFinding] | list[CorrelatedFinding],
    ) -> ChartData:
        """Generate asset chart data.

        Args:
            findings: Findings.

        Returns:
            Chart data.
        """
        # Count by asset
        asset_counts: dict[str, int] = defaultdict(int)
        for finding in findings:
            if hasattr(finding, 'affected_asset'):
                asset = finding.affected_asset
                if asset and asset.value:
                    asset_counts[asset.value] += 1
            elif hasattr(finding, 'asset_id'):
                if finding.asset_id:
                    asset_counts[finding.asset_id] += 1

        # Sort by count and take top 10
        sorted_assets = sorted(asset_counts.items(), key=lambda x: x[1], reverse=True)[:10]

        labels = [a[0] for a in sorted_assets]
        data = [a[1] for a in sorted_assets]

        dataset = ChartDataset(
            label="Findings",
            data=data,
            color="#2ecc71",
        )

        return ChartData(
            chart_id="asset_distribution",
            chart_type="bar",
            title="Top Assets by Findings",
            labels=labels,
            datasets=[dataset],
            options={
                "x_axis": "Asset",
                "y_axis": "Findings",
                "horizontal": True,
            },
        )

    def generate_type_distribution(
        self,
        findings: list[CanonicalFinding] | list[CorrelatedFinding],
    ) -> ChartData:
        """Generate asset type distribution.

        Args:
            findings: Findings.

        Returns:
            Chart data.
        """
        type_counts: dict[str, int] = defaultdict(int)
        for finding in findings:
            if hasattr(finding, 'affected_asset'):
                asset = finding.affected_asset
                if asset and asset.asset_type:
                    type_counts[asset.asset_type.value] += 1

        labels = list(type_counts.keys())
        data = [type_counts[l] for l in labels]

        dataset = ChartDataset(
            label="Assets",
            data=data,
            color="#9b59b6",
        )

        return ChartData(
            chart_id="asset_type_distribution",
            chart_type="pie",
            title="Asset Type Distribution",
            labels=labels,
            datasets=[dataset],
        )
