"""Chart Model for Sentinel SIEM Reporting Engine.

Chart definitions for reports.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ChartData:
    """Immutable chart data.

    Contains data for rendering charts.

    Attributes:
        chart_id: Chart identifier.
        chart_type: Chart type.
        title: Chart title.
        labels: Data labels.
        datasets: Data datasets.
        options: Chart options.
        metadata: Chart metadata.
    """

    chart_id: str = ""
    chart_type: str = ""
    title: str = ""
    labels: list[str] = field(default_factory=list)
    datasets: list[ChartDataset] = field(default_factory=list)
    options: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "chart_id": self.chart_id,
            "chart_type": self.chart_type,
            "title": self.title,
            "labels": self.labels,
            "datasets": [d.to_dict() for d in self.datasets],
            "options": self.options,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ChartData:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            ChartData instance.
        """
        return cls(
            chart_id=data.get("chart_id", ""),
            chart_type=data.get("chart_type", ""),
            title=data.get("title", ""),
            labels=data.get("labels", []),
            datasets=[ChartDataset.from_dict(d) for d in data.get("datasets", [])],
            options=data.get("options", {}),
            metadata=data.get("metadata", {}),
        )


@dataclass(frozen=True)
class ChartDataset:
    """Immutable chart dataset.

    Contains dataset for a chart.

    Attributes:
        label: Dataset label.
        data: Data values.
        color: Dataset color.
        options: Dataset options.
    """

    label: str = ""
    data: list[float] = field(default_factory=list)
    color: str = "#000000"
    options: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "label": self.label,
            "data": self.data,
            "color": self.color,
            "options": self.options,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ChartDataset:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            ChartDataset instance.
        """
        return cls(
            label=data.get("label", ""),
            data=data.get("data", []),
            color=data.get("color", "#000000"),
            options=data.get("options", {}),
        )
