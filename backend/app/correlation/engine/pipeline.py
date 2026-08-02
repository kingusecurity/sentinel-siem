"""Pipeline for Sentinel SIEM Correlation Engine.

Correlation pipeline processing.
"""

from __future__ import annotations

from typing import Any, Callable, Awaitable

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.models.correlation_group import CorrelationGroup
from app.correlation.models.correlated_finding import CorrelatedFinding

logger = structlog.get_logger()


class CorrelationPipeline:
    """Correlation pipeline.

    Processes findings through correlation steps.

    Example:
        pipeline = CorrelationPipeline()
        correlated = await pipeline.process(findings)
    """

    def __init__(self) -> None:
        """Initialize pipeline."""
        self._steps: list[Callable[[list[CanonicalFinding]], Awaitable[list[CorrelatedFinding]]]] = []

    def add_step(
        self,
        step: Callable[[list[CanonicalFinding]], Awaitable[list[CorrelatedFinding]]],
    ) -> None:
        """Add pipeline step.

        Args:
            step: Pipeline step.
        """
        self._steps.append(step)

    async def process(
        self,
        findings: list[CanonicalFinding],
    ) -> list[CorrelatedFinding]:
        """Process findings through pipeline.

        Args:
            findings: Input findings.

        Returns:
            Correlated findings.
        """
        if not self._steps:
            return []

        current = findings
        result = []

        for step in self._steps:
            try:
                output = await step(current)
                if output:
                    result.extend(output)
                    current = []  # Clear for next step
            except Exception as e:
                logger.error(
                    "pipeline_step_error",
                    step=step.__name__ if hasattr(step, '__name__') else str(step),
                    error=str(e),
                )

        return result


class PipelineStep:
    """Pipeline step base class.

    Base class for pipeline steps.
    """

    async def process(
        self,
        findings: list[CanonicalFinding],
    ) -> list[CorrelatedFinding]:
        """Process findings.

        Args:
            findings: Input findings.

        Returns:
            Output findings.
        """
        raise NotImplementedError
