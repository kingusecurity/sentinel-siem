"""Metrics Collector for Sentinel SIEM.

Metrics collection for normalization activities.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import structlog

logger = structlog.get_logger()


class NormalizationMetrics:
    """Normalization metrics collector.

    Collects and reports normalization metrics.

    Example:
        metrics = NormalizationMetrics()
        metrics.record_normalization("nmap", 100, 0.5)
        stats = metrics.get_statistics()
    """

    def __init__(self) -> None:
        """Initialize metrics."""
        self._metrics: dict[str, list[dict[str, Any]]] = {}

    def record_normalization(
        self,
        scanner_id: str,
        finding_count: int,
        duration_ms: float,
        valid_count: int = 0,
        invalid_count: int = 0,
    ) -> None:
        """Record normalization metrics.

        Args:
            scanner_id: Scanner ID.
            finding_count: Number of findings.
            duration_ms: Duration in milliseconds.
            valid_count: Number of valid findings.
            invalid_count: Number of invalid findings.
        """
        if scanner_id not in self._metrics:
            self._metrics[scanner_id] = []

        self._metrics[scanner_id].append({
            "timestamp": datetime.utcnow().isoformat(),
            "finding_count": finding_count,
            "duration_ms": duration_ms,
            "valid_count": valid_count,
            "invalid_count": invalid_count,
        })

    def record_enrichment(
        self,
        scanner_id: str,
        finding_id: str,
        enrichments_applied: list[str],
    ) -> None:
        """Record enrichment metrics.

        Args:
            scanner_id: Scanner ID.
            finding_id: Finding ID.
            enrichments_applied: List of enrichments applied.
        """
        if scanner_id not in self._metrics:
            self._metrics[scanner_id] = []

        self._metrics[scanner_id].append({
            "timestamp": datetime.utcnow().isoformat(),
            "event_type": "enrichment",
            "finding_id": finding_id,
            "enrichments_applied": enrichments_applied,
        })

    def record_validation(
        self,
        scanner_id: str,
        finding_id: str,
        is_valid: bool,
        errors: list[str],
    ) -> None:
        """Record validation metrics.

        Args:
            scanner_id: Scanner ID.
            finding_id: Finding ID.
            is_valid: Whether finding is valid.
            errors: Validation errors.
        """
        if scanner_id not in self._metrics:
            self._metrics[scanner_id] = []

        self._metrics[scanner_id].append({
            "timestamp": datetime.utcnow().isoformat(),
            "event_type": "validation",
            "finding_id": finding_id,
            "is_valid": is_valid,
            "errors": errors,
        })

    def get_statistics(self, scanner_id: str | None = None) -> dict[str, Any]:
        """Get metrics statistics.

        Args:
            scanner_id: Optional scanner ID filter.

        Returns:
            Statistics.
        """
        if scanner_id:
            metrics = self._metrics.get(scanner_id, [])
            return self._calculate_statistics(scanner_id, metrics)

        # Statistics for all scanners
        all_stats = {}
        for sid, metrics in self._metrics.items():
            all_stats[sid] = self._calculate_statistics(sid, metrics)

        return all_stats

    def _calculate_statistics(
        self,
        scanner_id: str,
        metrics: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Calculate statistics for scanner.

        Args:
            scanner_id: Scanner ID.
            metrics: Metrics data.

        Returns:
            Statistics.
        """
        if not metrics:
            return {"scanner_id": scanner_id, "total_records": 0}

        total_findings = sum(m.get("finding_count", 0) for m in metrics)
        total_duration = sum(m.get("duration_ms", 0) for m in metrics)
        total_valid = sum(m.get("valid_count", 0) for m in metrics)
        total_invalid = sum(m.get("invalid_count", 0) for m in metrics)

        avg_duration = total_duration / len(metrics) if metrics else 0

        return {
            "scanner_id": scanner_id,
            "total_records": len(metrics),
            "total_findings": total_findings,
            "total_duration_ms": total_duration,
            "average_duration_ms": avg_duration,
            "total_valid": total_valid,
            "total_invalid": total_invalid,
            "success_rate": total_valid / (total_valid + total_invalid) if (total_valid + total_invalid) > 0 else 0,
        }

    def get_trends(
        self,
        scanner_id: str,
        hours: int = 24,
    ) -> dict[str, Any]:
        """Get trends for scanner.

        Args:
            scanner_id: Scanner ID.
            hours: Number of hours to analyze.

        Returns:
            Trends data.
        """
        metrics = self._metrics.get(scanner_id, [])

        # Group by hour
        hourly_data: dict[str, list[int]] = {}
        for m in metrics:
            timestamp = m.get("timestamp", "")
            if timestamp:
                hour = timestamp[:13]  # YYYY-MM-DDTHH
                if hour not in hourly_data:
                    hourly_data[hour] = []
                hourly_data[hour].append(m.get("finding_count", 0))

        # Calculate hourly averages
        hourly_averages = {}
        for hour, counts in hourly_data.items():
            hourly_averages[hour] = sum(counts) / len(counts) if counts else 0

        return {
            "scanner_id": scanner_id,
            "hourly_averages": hourly_averages,
            "total_hours": len(hourly_data),
        }

    def clear(self, scanner_id: str | None = None) -> None:
        """Clear metrics.

        Args:
            scanner_id: Optional scanner ID to clear.
        """
        if scanner_id:
            self._metrics.pop(scanner_id, None)
        else:
            self._metrics.clear()
