"""Pipeline for Sentinel SIEM.

Normalization pipeline processing.
"""

from __future__ import annotations

import uuid
from typing import Any, Callable, Awaitable

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.normalization.canonical.confidence import Confidence
from app.normalization.canonical.reference import Reference, ReferenceType

logger = structlog.get_logger()


class NormalizationPipeline:
    """Normalization pipeline.

    Processes findings through normalization steps.

    Example:
        pipeline = NormalizationPipeline()
        finding = await pipeline.process(finding)
    """

    def __init__(self) -> None:
        """Initialize pipeline."""
        self._steps: list[Callable[[CanonicalFinding], Awaitable[CanonicalFinding]]] = [
            self._generate_finding_id,
            self._normalize_severity,
            self._normalize_confidence,
            self._normalize_references,
            self._normalize_tags,
        ]

    async def process(self, finding: CanonicalFinding) -> CanonicalFinding:
        """Process finding through pipeline.

        Args:
            finding: Finding to process.

        Returns:
            Processed finding.
        """
        processed = finding

        for step in self._steps:
            try:
                processed = await step(processed)
            except Exception as e:
                logger.warning(
                    "pipeline_step_error",
                    step=step.__name__,
                    finding_id=finding.finding_id,
                    error=str(e),
                )

        return processed

    async def _generate_finding_id(
        self,
        finding: CanonicalFinding,
    ) -> CanonicalFinding:
        """Generate finding ID if missing.

        Args:
            finding: Finding.

        Returns:
            Finding with ID.
        """
        if not finding.finding_id:
            finding.finding_id = str(uuid.uuid4())
        return finding

    async def _normalize_severity(
        self,
        finding: CanonicalFinding,
    ) -> CanonicalFinding:
        """Normalize severity.

        Args:
            finding: Finding.

        Returns:
            Finding with normalized severity.
        """
        if finding.severity is None:
            finding.severity = Severity.UNKNOWN

        return finding

    async def _normalize_confidence(
        self,
        finding: CanonicalFinding,
    ) -> CanonicalFinding:
        """Normalize confidence.

        Args:
            finding: Finding.

        Returns:
            Finding with normalized confidence.
        """
        if finding.confidence is None:
            finding.confidence = Confidence.UNKNOWN

        return finding

    async def _normalize_references(
        self,
        finding: CanonicalFinding,
    ) -> CanonicalFinding:
        """Normalize references.

        Args:
            finding: Finding.

        Returns:
            Finding with normalized references.
        """
        if finding.references is None:
            finding.references = []

        return finding

    async def _normalize_tags(
        self,
        finding: CanonicalFinding,
    ) -> CanonicalFinding:
        """Normalize tags.

        Args:
            finding: Finding.

        Returns:
            Finding with normalized tags.
        """
        if finding.tags is None:
            finding.tags = []

        # Add scanner tag
        if finding.scanner_id and finding.scanner_id not in finding.tags:
            finding.tags.append(finding.scanner_id.lower())

        return finding
