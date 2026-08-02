"""Normalizer for Sentinel SIEM.

Main normalization engine.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.engine.registry import AdapterRegistry
from app.normalization.engine.dispatcher import NormalizationDispatcher
from app.normalization.engine.validator import FindingValidator
from app.normalization.engine.pipeline import NormalizationPipeline
from app.normalization.enrichment.references import ReferenceEnricher
from app.normalization.enrichment.cve import CVEEnricher
from app.normalization.enrichment.cwe import CWEEnricher
from app.normalization.enrichment.cvss import CVSSEnricher
from app.normalization.enrichment.tags import TagEnricher

logger = structlog.get_logger()


class NormalizationEngine:
    """Main normalization engine.

    Orchestrates the normalization process.

    Example:
        engine = NormalizationEngine()
        findings = await engine.normalize("nmap", raw_output)
    """

    def __init__(
        self,
        registry: AdapterRegistry | None = None,
        pipeline: NormalizationPipeline | None = None,
        validator: FindingValidator | None = None,
    ) -> None:
        """Initialize engine.

        Args:
            registry: Adapter registry.
            pipeline: Normalization pipeline.
            validator: Finding validator.
        """
        self._registry = registry or AdapterRegistry()
        self._dispatcher = NormalizationDispatcher(self._registry)
        self._pipeline = pipeline or NormalizationPipeline()
        self._validator = validator or FindingValidator()

        # Initialize enrichers
        self._enrichers = [
            ReferenceEnricher(),
            CVEEnricher(),
            CWEEnricher(),
            CVSSEnricher(),
            TagEnricher(),
        ]

    @property
    def registry(self) -> AdapterRegistry:
        """Get adapter registry."""
        return self._registry

    @property
    def pipeline(self) -> NormalizationPipeline:
        """Get normalization pipeline."""
        return self._pipeline

    async def normalize(
        self,
        scanner_id: str,
        raw_output: dict[str, Any],
        context: dict[str, Any] | None = None,
        validate: bool = True,
        enrich: bool = True,
    ) -> list[CanonicalFinding]:
        """Normalize scanner output.

        Args:
            scanner_id: Scanner ID.
            raw_output: Raw scanner output.
            context: Additional context.
            validate: Whether to validate findings.
            enrich: Whether to enrich findings.

        Returns:
            List of normalized findings.
        """
        # Dispatch normalization
        findings = await self._dispatcher.dispatch(scanner_id, raw_output, context)

        # Process through pipeline
        processed_findings = []
        for finding in findings:
            processed = await self._pipeline.process(finding)
            processed_findings.append(processed)

        # Enrich findings
        if enrich:
            enriched_findings = []
            for finding in processed_findings:
                enriched = await self._enrich_finding(finding)
                enriched_findings.append(enriched)
            processed_findings = enriched_findings

        # Validate findings
        if validate:
            valid_findings = []
            for finding in processed_findings:
                validation = self._validator.validate(finding)
                if validation["is_valid"]:
                    valid_findings.append(finding)
                else:
                    logger.warning(
                        "finding_validation_failed",
                        finding_id=finding.finding_id,
                        errors=validation["errors"],
                    )
            processed_findings = valid_findings

        logger.info(
            "normalization_complete",
            scanner_id=scanner_id,
            input_count=len(raw_output.get("findings", [])),
            output_count=len(processed_findings),
        )

        return processed_findings

    async def normalize_batch(
        self,
        items: list[dict[str, Any]],
    ) -> list[CanonicalFinding]:
        """Normalize batch of items.

        Args:
            items: List of items with scanner_id and raw_output.

        Returns:
            List of normalized findings.
        """
        all_findings = []

        for item in items:
            scanner_id = item.get("scanner_id", "")
            raw_output = item.get("raw_output", {})
            context = item.get("context")

            findings = await self.normalize(scanner_id, raw_output, context)
            all_findings.extend(findings)

        return all_findings

    async def _enrich_finding(self, finding: CanonicalFinding) -> CanonicalFinding:
        """Enrich finding with additional data.

        Args:
            finding: Finding to enrich.

        Returns:
            Enriched finding.
        """
        enriched = finding

        for enricher in self._enrichers:
            try:
                enriched = await enricher.enrich(enriched)
            except Exception as e:
                logger.warning(
                    "enrichment_error",
                    enricher=enricher.__class__.__name__,
                    finding_id=finding.finding_id,
                    error=str(e),
                )

        return enriched

    def register_adapter(self, adapter: Any) -> None:
        """Register normalization adapter.

        Args:
            adapter: Adapter to register.
        """
        self._registry.register(adapter)

    def get_adapter(self, scanner_id: str) -> Any | None:
        """Get adapter by scanner ID.

        Args:
            scanner_id: Scanner ID.

        Returns:
            Adapter or None.
        """
        return self._registry.get(scanner_id)

    def get_supported_scanners(self) -> list[str]:
        """Get supported scanner IDs.

        Returns:
            List of scanner IDs.
        """
        return self._dispatcher.get_supported_scanners()
