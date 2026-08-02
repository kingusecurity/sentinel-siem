"""Evidence Service for Sentinel SIEM Reporting Engine.

Evidence processing service.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.evidence import Evidence
from app.reporting.models.evidence import EvidenceEntry, EvidenceSection
from app.reporting.models.report import Report

logger = structlog.get_logger()


class EvidenceService:
    """Evidence service.

    Processes evidence for reports.

    Example:
        service = EvidenceService()
        section = service.create_evidence_section(findings)
    """

    def __init__(self) -> None:
        """Initialize service."""
        pass

    def create_evidence_section(
        self,
        findings: list[CanonicalFinding],
        title: str = "Evidence Details",
    ) -> EvidenceSection:
        """Create evidence section from findings.

        Args:
            findings: Findings with evidence.
            title: Section title.

        Returns:
            Evidence section.
        """
        entries = []

        for finding in findings:
            finding_entries = self._extract_evidence(finding)
            entries.extend(finding_entries)

        summary = self._generate_summary(entries)

        return EvidenceSection(
            section_id="evidence_section",
            title=title,
            entries=entries,
            summary=summary,
        )

    def _extract_evidence(self, finding: CanonicalFinding) -> list[EvidenceEntry]:
        """Extract evidence from finding.

        Args:
            finding: Finding.

        Returns:
            List of evidence entries.
        """
        entries = []

        for evidence in finding.evidence:
            entry = EvidenceEntry(
                evidence_id=evidence.evidence_id,
                finding_id=finding.finding_id,
                evidence_type=evidence.evidence_type,
                title=f"{evidence.evidence_type} - {finding.title}",
                description=evidence.description,
                content=evidence.raw_data,
                source=evidence.source,
                timestamp=finding.discovery_time,
                tags=finding.tags,
            )
            entries.append(entry)

        return entries

    def _generate_summary(self, entries: list[EvidenceEntry]) -> str:
        """Generate evidence summary.

        Args:
            entries: Evidence entries.

        Returns:
            Summary text.
        """
        if not entries:
            return "No evidence collected."

        type_counts: dict[str, int] = {}
        for entry in entries:
            evidence_type = entry.evidence_type
            type_counts[evidence_type] = type_counts.get(evidence_type, 0) + 1

        summary_parts = [f"Total evidence items: {len(entries)}"]
        for evidence_type, count in type_counts.items():
            summary_parts.append(f"- {evidence_type}: {count}")

        return "\n".join(summary_parts)

    def link_evidence_to_findings(
        self,
        findings: list[CanonicalFinding],
    ) -> dict[str, list[EvidenceEntry]]:
        """Link evidence to findings.

        Args:
            findings: Findings.

        Returns:
            Mapping of finding IDs to evidence.
        """
        mapping: dict[str, list[EvidenceEntry]] = {}

        for finding in findings:
            entries = self._extract_evidence(finding)
            if entries:
                mapping[finding.finding_id] = entries

        return mapping

    def get_evidence_statistics(
        self,
        findings: list[CanonicalFinding],
    ) -> dict[str, Any]:
        """Get evidence statistics.

        Args:
            findings: Findings.

        Returns:
            Statistics.
        """
        total_evidence = 0
        type_counts: dict[str, int] = {}
        source_counts: dict[str, int] = {}

        for finding in findings:
            for evidence in finding.evidence:
                total_evidence += 1

                evidence_type = evidence.evidence_type
                type_counts[evidence_type] = type_counts.get(evidence_type, 0) + 1

                source = evidence.source
                if source:
                    source_counts[source] = source_counts.get(source, 0) + 1

        return {
            "total_evidence": total_evidence,
            "type_counts": type_counts,
            "source_counts": source_counts,
            "findings_with_evidence": sum(1 for f in findings if f.evidence),
        }
