"""Metrics for Sentinel SIEM.

Scanner metrics collection.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

import structlog

logger = structlog.get_logger()


class ScannerMetrics:
    """Scanner metrics.

    Collects and reports scanner metrics.

    Example:
        metrics = ScannerMetrics()
        metrics.record_execution("nmap", 120.5, True)
        report = metrics.get_report("nmap")
    """

    def __init__(self) -> None:
        """Initialize metrics."""
        self._metrics: dict[str, dict[str, Any]] = {}

    def record_execution(
        self,
        scanner_id: str,
        duration_seconds: float,
        success: bool,
        findings_count: int = 0,
        target_count: int = 1,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Record execution metric.

        Args:
            scanner_id: Scanner ID.
            duration_seconds: Execution duration.
            success: Whether successful.
            findings_count: Number of findings.
            target_count: Number of targets.
            metadata: Additional metadata.
        """
        if scanner_id not in self._metrics:
            self._metrics[scanner_id] = {
                "total_executions": 0,
                "successful_executions": 0,
                "failed_executions": 0,
                "total_duration_seconds": 0.0,
                "total_findings": 0,
                "total_targets": 0,
                "execution_times": [],
                "last_execution": None,
            }

        metrics = self._metrics[scanner_id]

        # Update counts
        metrics["total_executions"] += 1
        if success:
            metrics["successful_executions"] += 1
        else:
            metrics["failed_executions"] += 1

        # Update totals
        metrics["total_duration_seconds"] += duration_seconds
        metrics["total_findings"] += findings_count
        metrics["total_targets"] += target_count

        # Track execution times
        metrics["execution_times"].append(duration_seconds)
        if len(metrics["execution_times"]) > 1000:
            metrics["execution_times"] = metrics["execution_times"][-1000:]

        # Update last execution
        metrics["last_execution"] = datetime.now(timezone.utc).isoformat()

    def get_report(self, scanner_id: str) -> dict[str, Any]:
        """Get metrics report for scanner.

        Args:
            scanner_id: Scanner ID.

        Returns:
            Metrics report.
        """
        metrics = self._metrics.get(scanner_id, {})

        if not metrics:
            return {"scanner_id": scanner_id, "no_data": True}

        total = metrics["total_executions"]
        successful = metrics["successful_executions"]
        duration = metrics["total_duration_seconds"]
        exec_times = metrics["execution_times"]

        return {
            "scanner_id": scanner_id,
            "total_executions": total,
            "successful_executions": successful,
            "failed_executions": metrics["failed_executions"],
            "success_rate": (successful / total * 100) if total > 0 else 0,
            "total_duration_seconds": duration,
            "average_duration": (duration / total) if total > 0 else 0,
            "min_duration": min(exec_times) if exec_times else 0,
            "max_duration": max(exec_times) if exec_times else 0,
            "p50_duration": self._percentile(exec_times, 50),
            "p95_duration": self._percentile(exec_times, 95),
            "p99_duration": self._percentile(exec_times, 99),
            "total_findings": metrics["total_findings"],
            "findings_per_execution": (metrics["total_findings"] / total) if total > 0 else 0,
            "total_targets": metrics["total_targets"],
            "targets_per_execution": (metrics["total_targets"] / total) if total > 0 else 0,
            "last_execution": metrics["last_execution"],
        }

    def get_all_reports(self) -> dict[str, dict[str, Any]]:
        """Get all scanner reports.

        Returns:
            All scanner reports.
        """
        return {
            scanner_id: self.get_report(scanner_id)
            for scanner_id in self._metrics
        }

    def get_summary(self) -> dict[str, Any]:
        """Get metrics summary.

        Returns:
            Summary.
        """
        total_executions = sum(m["total_executions"] for m in self._metrics.values())
        total_successful = sum(m["successful_executions"] for m in self._metrics.values())
        total_findings = sum(m["total_findings"] for m in self._metrics.values())

        return {
            "total_scanners": len(self._metrics),
            "total_executions": total_executions,
            "total_successful": total_successful,
            "total_failed": total_executions - total_successful,
            "overall_success_rate": (total_successful / total_executions * 100) if total_executions > 0 else 0,
            "total_findings": total_findings,
            "findings_per_execution": (total_findings / total_executions) if total_executions > 0 else 0,
        }

    def reset(self, scanner_id: str | None = None) -> None:
        """Reset metrics.

        Args:
            scanner_id: Scanner ID (None for all).
        """
        if scanner_id:
            self._metrics.pop(scanner_id, None)
        else:
            self._metrics.clear()

    def _percentile(self, data: list[float], percentile: int) -> float:
        """Calculate percentile.

        Args:
            data: Data list.
            percentile: Percentile.

        Returns:
            Percentile value.
        """
        if not data:
            return 0.0

        sorted_data = sorted(data)
        index = int(len(sorted_data) * percentile / 100)
        index = min(index, len(sorted_data) - 1)
        return sorted_data[index]


class ExecutionTimer:
    """Execution timer.

    Times execution duration.

    Example:
        timer = ExecutionTimer("nmap")
        timer.start()
        # ... execute ...
        timer.stop()
    """

    def __init__(self, scanner_id: str) -> None:
        """Initialize timer.

        Args:
            scanner_id: Scanner ID.
        """
        self._scanner_id = scanner_id
        self._start_time: float | None = None
        self._end_time: float | None = None

    def start(self) -> None:
        """Start timer."""
        self._start_time = time.time()

    def stop(self) -> float:
        """Stop timer.

        Returns:
            Duration in seconds.
        """
        self._end_time = time.time()
        return self.duration

    @property
    def duration(self) -> float:
        """Get duration.

        Returns:
            Duration in seconds.
        """
        if self._start_time is None:
            return 0.0
        end = self._end_time or time.time()
        return end - self._start_time

    @property
    def is_running(self) -> bool:
        """Check if timer is running."""
        return self._start_time is not None and self._end_time is None
