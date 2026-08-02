"""Correlator for Sentinel SIEM Correlation Engine.

Main correlation engine.
"""

from __future__ import annotations

import uuid
from typing import Any
from collections import defaultdict

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.models.correlated_finding import CorrelatedFinding
from app.correlation.models.correlation_group import CorrelationGroup
from app.correlation.engine.matcher import FindingMatcher
from app.correlation.engine.scorer import FindingScorer
from app.correlation.engine.merger import FindingMerger
from app.correlation.engine.deduplicator import FindingDeduplicator
from app.correlation.engine.registry import RuleRegistry
from app.correlation.scoring.similarity import SimilarityScorer
from app.correlation.scoring.confidence import ConfidenceScorer

logger = structlog.get_logger()


class CorrelationEngine:
    """Main correlation engine.

    Orchestrates the correlation process.

    Example:
        engine = CorrelationEngine()
        correlated = await engine.correlate(findings)
    """

    def __init__(
        self,
        registry: RuleRegistry | None = None,
        matcher: FindingMatcher | None = None,
        scorer: FindingScorer | None = None,
        merger: FindingMerger | None = None,
        deduplicator: FindingDeduplicator | None = None,
        similarity_threshold: float = 0.8,
    ) -> None:
        """Initialize engine.

        Args:
            registry: Rule registry.
            matcher: Finding matcher.
            scorer: Finding scorer.
            merger: Finding merger.
            deduplicator: Finding deduplicator.
            similarity_threshold: Similarity threshold.
        """
        self._registry = registry or RuleRegistry.create_default()
        self._matcher = matcher or FindingMatcher(self._registry.get_rules())
        self._scorer = scorer or FindingScorer()
        self._merger = merger or FindingMerger()
        self._deduplicator = deduplicator or FindingDeduplicator(similarity_threshold)

    @property
    def registry(self) -> RuleRegistry:
        """Get rule registry."""
        return self._registry

    @property
    def matcher(self) -> FindingMatcher:
        """Get finding matcher."""
        return self._matcher

    @property
    def scorer(self) -> FindingScorer:
        """Get finding scorer."""
        return self._scorer

    @property
    def merger(self) -> FindingMerger:
        """Get finding merger."""
        return self._merger

    @property
    def deduplicator(self) -> FindingDeduplicator:
        """Get finding deduplicator."""
        return self._deduplicator

    async def correlate(
        self,
        findings: list[CanonicalFinding],
        options: dict[str, Any] | None = None,
    ) -> list[CorrelatedFinding]:
        """Correlate findings.

        Args:
            findings: Input findings.
            options: Correlation options.

        Returns:
            Correlated findings.
        """
        if not findings:
            return []

        options = options or {}

        logger.info(
            "correlation_started",
            finding_count=len(findings),
        )

        # Step 1: Group findings
        groups = self._group_findings(findings, options)

        logger.info(
            "grouping_complete",
            group_count=len(groups),
        )

        # Step 2: Process each group
        correlated_findings = []

        for group in groups:
            try:
                correlated = await self._process_group(group, options)
                if correlated:
                    correlated_findings.append(correlated)
            except Exception as e:
                logger.error(
                    "group_processing_error",
                    group_id=group.group_id,
                    error=str(e),
                )

        logger.info(
            "correlation_complete",
            input_count=len(findings),
            output_count=len(correlated_findings),
        )

        return correlated_findings

    def _group_findings(
        self,
        findings: list[CanonicalFinding],
        options: dict[str, Any],
    ) -> list[CorrelationGroup]:
        """Group findings.

        Args:
            findings: Input findings.
            options: Options.

        Returns:
            List of correlation groups.
        """
        # Group by rule-based keys
        groups: dict[str, list[CanonicalFinding]] = defaultdict(list)

        for finding in findings:
            # Try each rule for grouping
            group_key = None

            for rule in self._registry.get_rules():
                try:
                    key = rule.get_group_key(finding)
                    if key:
                        group_key = key
                        break
                except Exception:
                    continue

            if group_key is None:
                # Use finding ID as fallback (no grouping)
                group_key = f"single:{finding.finding_id}"

            groups[group_key].append(finding)

        # Create correlation groups
        correlation_groups = []

        for key, group_findings in groups.items():
            group = CorrelationGroup(
                group_id=str(uuid.uuid4()),
                findings=group_findings,
                group_key=key,
                group_type=self._determine_group_type(key),
            )
            correlation_groups.append(group)

        return correlation_groups

    def _determine_group_type(self, key: str) -> str:
        """Determine group type from key.

        Args:
            key: Group key.

        Returns:
            Group type.
        """
        if key.startswith("cve:"):
            return "cve"
        elif key.startswith("software:"):
            return "software"
        elif key.startswith("service:"):
            return "service"
        elif key.startswith("network:"):
            return "network"
        elif key.startswith("web:"):
            return "web"
        elif key.startswith("fingerprint:"):
            return "fingerprint"
        elif key.startswith("single:"):
            return "single"
        else:
            return "other"

    async def _process_group(
        self,
        group: CorrelationGroup,
        options: dict[str, Any],
    ) -> CorrelatedFinding | None:
        """Process correlation group.

        Args:
            group: Correlation group.
            options: Options.

        Returns:
            Correlated finding or None.
        """
        # Single finding - just convert
        if group.finding_count == 1:
            return self._convert_single(group.findings[0])

        # Deduplicate
        deduplicated = self._deduplicator.deduplicate(group)

        if deduplicated.finding_count == 1:
            return self._convert_single(deduplicated.findings[0])

        # Merge findings
        correlated = self._merger.merge(deduplicated)

        # Calculate confidence
        confidence = self._scorer.calculate_confidence(correlated, deduplicated.findings)

        # Create new finding with confidence
        correlated = CorrelatedFinding(
            correlation_id=correlated.correlation_id,
            canonical_finding_ids=correlated.canonical_finding_ids,
            title=correlated.title,
            description=correlated.description,
            severity=correlated.severity,
            confidence=confidence,
            affected_asset=correlated.affected_asset,
            affected_service=correlated.affected_service,
            affected_port=correlated.affected_port,
            affected_url=correlated.affected_url,
            evidence_bundle=correlated.evidence_bundle,
            scanner_sources=correlated.scanner_sources,
            references=correlated.references,
            cve_ids=correlated.cve_ids,
            cwe_ids=correlated.cwe_ids,
            cvss_score=correlated.cvss_score,
            cvss_vector=correlated.cvss_vector,
            attack_techniques=correlated.attack_techniques,
            capec_ids=correlated.capec_ids,
            owasp_top_10=correlated.owasp_top_10,
            recommendations=correlated.recommendations,
            discovery_timeline=correlated.discovery_timeline,
            correlation_metadata=correlated.correlation_metadata,
            provenance=correlated.provenance,
            correlated_at=correlated.correlated_at,
            tags=correlated.tags,
        )

        return correlated

    def _convert_single(self, finding: CanonicalFinding) -> CorrelatedFinding:
        """Convert single finding to correlated finding.

        Args:
            finding: Canonical finding.

        Returns:
            Correlated finding.
        """
        from app.correlation.models.confidence import ConfidenceScore
        from app.correlation.models.evidence_bundle import EvidenceBundle
        from app.correlation.models.provenance import ProvenanceChain, ProvenanceRecord

        # Create evidence bundle
        evidence_bundle = EvidenceBundle(
            bundle_id=str(uuid.uuid4()),
            evidence=finding.evidence,
            sources=[finding.scanner_id] if finding.scanner_id else [],
        )

        # Create provenance
        provenance = ProvenanceChain(
            chain_id=str(uuid.uuid4()),
            records=[
                ProvenanceRecord(
                    finding_id=finding.finding_id,
                    scanner_id=finding.scanner_id,
                    detected_at=finding.discovery_time,
                    normalized_at=finding.normalized_at,
                )
            ],
        )

        # Create confidence score
        confidence = ConfidenceScore(
            score=finding.confidence.value if hasattr(finding.confidence, 'value') else 0.5,
            level=finding.confidence.value if hasattr(finding.confidence, 'value') else "unknown",
        )

        return CorrelatedFinding(
            correlation_id=str(uuid.uuid4()),
            canonical_finding_ids=[finding.finding_id],
            title=finding.title,
            description=finding.description,
            severity=finding.severity,
            confidence=confidence,
            affected_asset=finding.asset if hasattr(finding, 'asset') else None,
            affected_service=finding.affected_service,
            affected_port=finding.affected_port,
            affected_url=finding.url,
            evidence_bundle=evidence_bundle,
            scanner_sources=[finding.scanner_id] if finding.scanner_id else [],
            references=finding.references,
            cve_ids=finding.cve_ids,
            cwe_ids=finding.cwe_ids,
            cvss_score=finding.cvss_score,
            cvss_vector=finding.cvss_vector,
            recommendations=finding.remediation,
            discovery_timeline=[finding.discovery_time] if finding.discovery_time else [],
            provenance=provenance,
            correlated_at=finding.normalized_at,
            tags=finding.tags,
        )
