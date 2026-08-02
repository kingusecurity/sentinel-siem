"""Attack Surface Chart for Sentinel SIEM Reporting Engine.

Attack surface chart data.
"""

from __future__ import annotations

from typing import Any
from collections import defaultdict

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.models.correlated_finding import CorrelatedFinding
from app.reporting.models.chart import ChartData, ChartDataset

logger = structlog.get_logger()


class AttackSurfaceChart:
    """Attack surface chart.

    Generates attack surface chart data.

    Example:
        chart = AttackSurfaceChart()
        data = chart.generate(findings)
    """

    def __init__(self) -> None:
        """Initialize chart."""
        pass

    def generate(
        self,
        findings: list[CanonicalFinding] | list[CorrelatedFinding],
    ) -> ChartData:
        """Generate attack surface chart.

        Args:
            findings: Findings.

        Returns:
            Chart data.
        """
        # Count by service
        service_counts: dict[str, int] = defaultdict(int)
        for finding in findings:
            service = finding.affected_service if hasattr(finding, 'affected_service') else ""
            if service:
                service_counts[service] += 1

        # Sort by count
        sorted_services = sorted(service_counts.items(), key=lambda x: x[1], reverse=True)[:10]

        labels = [s[0] for s in sorted_services]
        data = [s[1] for s in sorted_services]

        dataset = ChartDataset(
            label="Findings",
            data=data,
            color="#e74c3c",
        )

        return ChartData(
            chart_id="attack_surface",
            chart_type="bar",
            title="Attack Surface by Service",
            labels=labels,
            datasets=[dataset],
            options={
                "x_axis": "Service",
                "y_axis": "Findings",
                "horizontal": True,
            },
        )

    def generate_port_distribution(
        self,
        findings: list[CanonicalFinding] | list[CorrelatedFinding],
    ) -> ChartData:
        """Generate port distribution chart.

        Args:
            findings: Findings.

        Returns:
            Chart data.
        """
        port_counts: dict[int, int] = defaultdict(int)
        for finding in findings:
            port = finding.affected_port if hasattr(finding, 'affected_port') else None
            if port:
                port_counts[port] += 1

        sorted_ports = sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:10]

        labels = [str(p[0]) for p in sorted_ports]
        data = [p[1] for p in sorted_ports]

        dataset = ChartDataset(
            label="Findings",
            data=data,
            color="#9b59b6",
        )

        return ChartData(
            chart_id="port_distribution",
            chart_type="bar",
            title="Top Ports by Findings",
            labels=labels,
            datasets=[dataset],
            options={
                "x_axis": "Port",
                "y_axis": "Findings",
            },
        )

    def generate_scanner_coverage(
        self,
        findings: list[CanonicalFinding],
    ) -> ChartData:
        """Generate scanner coverage chart.

        Args:
            findings: Findings.

        Returns:
            Chart data.
        """
        scanner_counts: dict[str, int] = defaultdict(int)
        for finding in findings:
            scanner_counts[finding.scanner_id] += 1

        labels = list(scanner_counts.keys())
        data = [scanner_counts[l] for l in labels]

        dataset = ChartDataset(
            label="Findings",
            data=data,
            color="#1abc9c",
        )

        return ChartData(
            chart_id="scanner_coverage",
            chart_type="pie",
            title="Scanner Coverage",
            labels=labels,
            datasets=[dataset],
        )
