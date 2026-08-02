"""Pipeline for Sentinel SIEM Reporting Engine.

Report generation pipeline.
"""

from __future__ import annotations

from typing import Any, Callable, Awaitable

import structlog

from app.reporting.models.report import Report

logger = structlog.get_logger()


class ReportingPipeline:
    """Reporting pipeline.

    Processes report generation through pipeline steps.

    Example:
        pipeline = ReportingPipeline()
        pipeline.add_step(aggregation_step)
        report = await pipeline.process(context)
    """

    def __init__(self) -> None:
        """Initialize pipeline."""
        self._steps: list[Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]] = []

    def add_step(
        self,
        step: Callable[[dict[str, Any]], Awaitable[dict[str, Any]]],
    ) -> None:
        """Add pipeline step.

        Args:
            step: Pipeline step.
        """
        self._steps.append(step)

    async def process(self, context: dict[str, Any]) -> Report:
        """Process through pipeline.

        Args:
            context: Pipeline context.

        Returns:
            Generated report.
        """
        current_context = context

        for step in self._steps:
            try:
                current_context = await step(current_context)
            except Exception as e:
                logger.error(
                    "pipeline_step_error",
                    step=step.__name__ if hasattr(step, '__name__') else str(step),
                    error=str(e),
                )
                raise

        # Extract report from context
        report = current_context.get("report")
        if report is None:
            raise ValueError("Pipeline did not produce a report")

        return report
