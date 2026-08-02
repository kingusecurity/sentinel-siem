"""Metrics Collector for Sentinel SIEM Correlation Engine.

Metrics collection for correlation activities.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import structlog

logger = structlog.get_logger()


class CorrelationMetrics:
    """Correlation metrics collector.

    Collects and reports correlation metrics.

    Example:
        metrics = CorrelationMetrics()
        metrics.record_correlation(100, 25, 0.5)
        stats = metrics.get_statistics()
    """

    def __init__(self) -> None:
        """Initialize metrics."""
        self._metrics: list[dict[str, Any]] = []
        self._rule_hits: dict[str, int] = {}
        self._false_merges: int = 0

    def record_correlation(
        self,
        input_count: int,
        output_count: int,
        duration_ms: float,
        correlation_rate: float = 0.0,
    ) -> None:
        """Record correlation metrics.

        Args:
            input_count: Input finding count.
            output_count: Output finding count.
            duration_ms: Duration in milliseconds.
            correlation_rate: Correlation rate.
        """
        self._metrics.append({
            "timestamp": datetime.utcnow().isoformat(),
            "input_count": input_count,
            "output_count": output_count,
            "duration_ms": duration_ms,
            "correlation_rate": correlation_rate,
            "deduplication_rate": 1.0 - (output_count / input_count if input_count > 0 else 0.0),
        })

    def record_rule_hit(self, rule_id: str) -> None:
        """Record rule hit.

        Args:
            rule_id: Rule identifier.
        """
        if rule_id not in self._rule_hits:
            self._rule_hits[rule_id] = 0
        self._rule_hits[rule_id] += 1

    def record_false_merge(self) -> None:
        """Record false merge indicator."""
        self._false_merges += 1

    def get_statistics(self) -> dict[str, Any]:
        """Get metrics statistics.

        Returns:
            Statistics.
        """
        if not self._metrics:
            return {"total_correlations": 0}

        total_input = sum(m["input_count"] for m in self._metrics)
        total_output = sum(m["output_count"] for m in self._metrics)
        total_duration = sum(m["duration_ms"] for m in self._metrics)

        avg_duration = total_duration / len(self._metrics) if self._metrics else 0
        avg_correlation_rate = (
            sum(m["correlation_rate"] for m in self._metrics) / len(self._metrics)
            if self._metrics else 0
        )

        return {
            "total_correlations": len(self._metrics),
            "total_input_findings": total_input,
            "total_output_findings": total_output,
            "average_duration_ms": avg_duration,
            "average_correlation_rate": avg_correlation_rate,
            "average_deduplication_rate": 1.0 - avg_correlation_rate,
            "rule_hits": self._rule_hits.copy(),
            "false_merges": self._false_merges,
        }

    def get_trends(self, hours: int = 24) -> dict[str, Any]:
        """Get trends.

        Args:
            hours: Number of hours to analyze.

        Returns:
            Trends data.
        """
        # Group by hour
        hourly_data: dict[str, list[dict[str, Any]]] = {}
        for m in self._metrics:
            timestamp = m.get("timestamp", "")
            if timestamp:
                hour = timestamp[:13]  # YYYY-MM-DDTHH
                if hour not in hourly_data:
                    hourly_data[hour] = []
                hourly_data[hour].append(m)

        # Calculate hourly averages
        hourly_averages = {}
        for hour, data in hourly_data.items():
            hourly_averages[hour] = {
                "input_count": sum(d["input_count"] for d in data) / len(data),
                "output_count": sum(d["output_count"] for d in data) / len(data),
                "duration_ms": sum(d["duration_ms"] for d in data) / len(data),
            }

        return {
            "hourly_averages": hourly_averages,
            "total_hours": len(hourly_data),
        }

    def clear(self) -> None:
        """Clear metrics."""
        self._metrics.clear()
        self._rule_hits.clear()
        self._false_merges = 0
