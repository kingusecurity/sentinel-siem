"""Profiling for Sentinel SIEM.

Performance profiling and tracing utilities.
"""

from __future__ import annotations

import time
from typing import Any
from dataclasses import dataclass, field
from contextlib import contextmanager
from collections import defaultdict


@dataclass
class ProfileResult:
    """Profiling result."""

    name: str
    duration_ms: float
    call_count: int = 1
    total_ms: float = 0.0
    avg_ms: float = 0.0
    min_ms: float = float("inf")
    max_ms: float = 0.0


class Profiler:
    """Performance profiler.

    Example:
        profiler = Profiler()

        with profiler.measure("database_query"):
            await db.execute(query)

        report = profiler.get_report()
    """

    def __init__(self) -> None:
        """Initialize the profiler."""
        self._results: dict[str, list[float]] = defaultdict(list)
        self._active: dict[str, float] = {}

    @contextmanager
    def measure(self, name: str):
        """Measure execution time.

        Args:
            name: Measurement name.
        """
        start = time.perf_counter()
        try:
            yield
        finally:
            duration = (time.perf_counter() - start) * 1000
            self._results[name].append(duration)

    def start(self, name: str) -> None:
        """Start a measurement.

        Args:
            name: Measurement name.
        """
        self._active[name] = time.perf_counter()

    def stop(self, name: str) -> float:
        """Stop a measurement.

        Args:
            name: Measurement name.

        Returns:
            Duration in milliseconds.
        """
        if name not in self._active:
            return 0.0

        start = self._active.pop(name)
        duration = (time.perf_counter() - start) * 1000
        self._results[name].append(duration)
        return duration

    def get_results(self, name: str) -> ProfileResult | None:
        """Get results for a measurement.

        Args:
            name: Measurement name.

        Returns:
            Profile result or None.
        """
        durations = self._results.get(name)
        if not durations:
            return None

        return ProfileResult(
            name=name,
            duration_ms=durations[-1],
            call_count=len(durations),
            total_ms=sum(durations),
            avg_ms=sum(durations) / len(durations),
            min_ms=min(durations),
            max_ms=max(durations),
        )

    def get_report(self) -> dict[str, ProfileResult]:
        """Get profiling report.

        Returns:
            Dictionary of profile results.
        """
        report = {}
        for name in self._results:
            result = self.get_results(name)
            if result:
                report[name] = result
        return report

    def reset(self) -> None:
        """Reset profiling data."""
        self._results.clear()
        self._active.clear()
