"""Merger for Sentinel SIEM Correlation Engine.

Finding merger engine.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.normalization.canonical.evidence import Evidence
from app.normalization.canonical.reference import Reference
from app.normalization.canonical.remediation import Remediation
from app.normalization.canonical.asset import Asset
from app.correlation.models.correlated_finding import CorrelatedFinding
from app.correlation.models.correlation_group import CorrelationGroup
from app.correlation.models.evidence_bundle import EvidenceBundle
from app.correlation.models.provenance import ProvenanceChain, ProvenanceRecord

logger = structlog.get_logger()


class FindingMerger:
    """Finding merger.

    Merges correlated findings into unified finding.

    Example:
        merger = FindingMerger()
        correlated = merger.merge(group)
    """

    def __init__(self) -> None:
        """Initialize merger."""
        pass

    def merge(self, group: CorrelationGroup) -> CorrelatedFinding:
        """Merge correlation group into correlated finding.

        Args:
            group: Correlation group.

        Returns:
            Correlated finding.
        """
        if not group.has_findings:
            raise ValueError("Cannot merge empty group")

        findings = group.findings

        # Merge basic fields
        title = self._merge_titles(findings)
        description = self._merge_descriptions(findings)
        severity = self._merge_severity(findings)
        asset = self._merge_assets(findings)
        service = self._merge_service(findings)
        port = self._merge_port(findings)
        url = self._merge_url(findings)

        # Merge evidence
        evidence_bundle = self._merge_evidence(findings)

        # Merge references
        references = self._merge_references(findings)

        # Merge CVEs/CWEs
        cve_ids = self._merge_cves(findings)
        cwe_ids = self._merge_cwes(findings)

        # Merge CVSS
        cvss_score, cvss_vector = self._merge_cvss(findings)

        # Merge recommendations
        recommendations = self._merge_recommendations(findings)

        # Build timeline
        timeline = self._build_timeline(findings)

        # Build provenance
        provenance = self._build_provenance(findings)

        # Collect scanner sources
        scanner_sources = list(set(f.scanner_id for f in findings if f.scanner_id))

        # Collect tags
        tags = self._merge_tags(findings)

        # Collect IDs
        canonical_ids = [f.finding_id for f in findings]

        return CorrelatedFinding(
            correlation_id=str(uuid.uuid4()),
            canonical_finding_ids=canonical_ids,
            title=title,
            description=description,
            severity=severity,
            affected_asset=asset,
            affected_service=service,
            affected_port=port,
            affected_url=url,
            evidence_bundle=evidence_bundle,
            scanner_sources=scanner_sources,
            references=references,
            cve_ids=cve_ids,
            cwe_ids=cwe_ids,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            recommendations=recommendations,
            discovery_timeline=timeline,
            provenance=provenance,
            correlated_at=datetime.now(timezone.utc),
            tags=tags,
        )

    def _merge_titles(self, findings: list[CanonicalFinding]) -> str:
        """Merge titles.

        Args:
            findings: Findings.

        Returns:
            Merged title.
        """
        # Use most common title
        titles = [f.title for f in findings if f.title]
        if not titles:
            return ""

        # Return longest (most descriptive)
        return max(titles, key=len)

    def _merge_descriptions(self, findings: list[CanonicalFinding]) -> str:
        """Merge descriptions.

        Args:
            findings: Findings.

        Returns:
            Merged description.
        """
        descriptions = [f.description for f in findings if f.description]
        if not descriptions:
            return ""

        # Return longest
        return max(descriptions, key=len)

    def _merge_severity(self, findings: list[CanonicalFinding]) -> Severity:
        """Merge severity.

        Args:
            findings: Findings.

        Returns:
            Highest severity.
        """
        severity_rank = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFORMATIONAL: 1,
            Severity.UNKNOWN: 0,
        }

        severities = [f.severity for f in findings]
        return max(severities, key=lambda s: severity_rank.get(s, 0))

    def _merge_assets(self, findings: list[CanonicalFinding]) -> Asset:
        """Merge assets.

        Args:
            findings: Findings.

        Returns:
            Merged asset.
        """
        # Find first non-empty asset
        for finding in findings:
            if finding.asset_id:
                return Asset(
                    asset_id=finding.asset_id,
                    value=finding.asset_id,
                )

        return Asset()

    def _merge_service(self, findings: list[CanonicalFinding]) -> str:
        """Merge services.

        Args:
            findings: Findings.

        Returns:
            Merged service.
        """
        services = [f.affected_service for f in findings if f.affected_service]
        if not services:
            return ""

        # Return most common
        from collections import Counter
        counter = Counter(services)
        return counter.most_common(1)[0][0]

    def _merge_port(self, findings: list[CanonicalFinding]) -> int | None:
        """Merge ports.

        Args:
            findings: Findings.

        Returns:
            Merged port.
        """
        ports = [f.affected_port for f in findings if f.affected_port is not None]
        if not ports:
            return None

        # Return most common
        from collections import Counter
        counter = Counter(ports)
        return counter.most_common(1)[0][0]

    def _merge_url(self, findings: list[CanonicalFinding]) -> str:
        """Merge URLs.

        Args:
            findings: Findings.

        Returns:
            Merged URL.
        """
        urls = [f.url for f in findings if f.url]
        if not urls:
            return ""

        # Return longest (most specific)
        return max(urls, key=len)

    def _merge_evidence(self, findings: list[CanonicalFinding]) -> EvidenceBundle:
        """Merge evidence.

        Args:
            findings: Findings.

        Returns:
            Evidence bundle.
        """
        all_evidence = []
        sources = []

        for finding in findings:
            all_evidence.extend(finding.evidence)
            if finding.scanner_id:
                sources.append(finding.scanner_id)

        # Deduplicate by evidence_id
        seen_ids = set()
        unique_evidence = []
        for e in all_evidence:
            if e.evidence_id not in seen_ids:
                unique_evidence.append(e)
                seen_ids.add(e.evidence_id)

        return EvidenceBundle(
            bundle_id=str(uuid.uuid4()),
            evidence=unique_evidence,
            sources=list(set(sources)),
        )

    def _merge_references(self, findings: list[CanonicalFinding]) -> list[Reference]:
        """Merge references.

        Args:
            findings: Findings.

        Returns:
            Merged references.
        """
        all_refs = []
        for finding in findings:
            all_refs.extend(finding.references)

        # Deduplicate by value
        seen_values = set()
        unique_refs = []
        for ref in all_refs:
            if ref.value not in seen_values:
                unique_refs.append(ref)
                seen_values.add(ref.value)

        return unique_refs

    def _merge_cves(self, findings: list[CanonicalFinding]) -> list[str]:
        """Merge CVEs.

        Args:
            findings: Findings.

        Returns:
            Merged CVEs.
        """
        all_cves = []
        for finding in findings:
            all_cves.extend(finding.cve_ids)

        return list(set(all_cves))

    def _merge_cwes(self, findings: list[CanonicalFinding]) -> list[str]:
        """Merge CWEs.

        Args:
            findings: Findings.

        Returns:
            Merged CWEs.
        """
        all_cwes = []
        for finding in findings:
            all_cwes.extend(finding.cwe_ids)

        return list(set(all_cwes))

    def _merge_cvss(
        self,
        findings: list[CanonicalFinding],
    ) -> tuple[float | None, str]:
        """Merge CVSS.

        Args:
            findings: Findings.

        Returns:
            Tuple of (cvss_score, cvss_vector).
        """
        scores = [(f.cvss_score, f.cvss_vector) for f in findings if f.cvss_score is not None]

        if not scores:
            return None, ""

        # Return highest score
        return max(scores, key=lambda x: x[0])

    def _merge_recommendations(
        self,
        findings: list[CanonicalFinding],
    ) -> list[Remediation]:
        """Merge recommendations.

        Args:
            findings: Findings.

        Returns:
            Merged recommendations.
        """
        all_recs = []
        for finding in findings:
            all_recs.extend(finding.remediation)

        # Deduplicate by description
        seen_descs = set()
        unique_recs = []
        for rec in all_recs:
            if rec.description not in seen_descs:
                unique_recs.append(rec)
                seen_descs.add(rec.description)

        return unique_recs

    def _build_timeline(self, findings: list[CanonicalFinding]) -> list[datetime]:
        """Build discovery timeline.

        Args:
            findings: Findings.

        Returns:
            Timeline of discovery times.
        """
        times = [f.discovery_time for f in findings if f.discovery_time]
        return sorted(set(times))

    def _build_provenance(self, findings: list[CanonicalFinding]) -> ProvenanceChain:
        """Build provenance chain.

        Args:
            findings: Findings.

        Returns:
            Provenance chain.
        """
        records = []

        for finding in findings:
            record = ProvenanceRecord(
                finding_id=finding.finding_id,
                scanner_id=finding.scanner_id,
                detected_at=finding.discovery_time,
                normalized_at=finding.normalized_at,
                correlated_at=datetime.now(timezone.utc),
                confidence_at_detection=finding.confidence.value if hasattr(finding.confidence, 'value') else 0.0,
            )
            records.append(record)

        return ProvenanceChain(
            chain_id=str(uuid.uuid4()),
            records=records,
        )

    def _merge_tags(self, findings: list[CanonicalFinding]) -> list[str]:
        """Merge tags.

        Args:
            findings: Findings.

        Returns:
            Merged tags.
        """
        all_tags = []
        for finding in findings:
            all_tags.extend(finding.tags)

        return list(set(all_tags))
