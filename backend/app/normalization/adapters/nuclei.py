"""Nuclei Adapter for Sentinel SIEM.

Adapter for normalizing Nuclei scanner output.
"""

from __future__ import annotations

import uuid
from typing import Any

from app.normalization.adapters.base import BaseAdapter
from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.normalization.canonical.confidence import Confidence
from app.normalization.canonical.evidence import VulnEvidence
from app.normalization.canonical.reference import (
    Reference,
    ReferenceType,
    CVEReference,
    CWEReference,
)
from app.normalization.canonical.asset import Asset, AssetType
from app.normalization.canonical.remediation import Remediation


class NucleiAdapter(BaseAdapter):
    """Nuclei scanner adapter.

    Normalizes Nuclei output to canonical findings.

    Example:
        adapter = NucleiAdapter()
        findings = await adapter.normalize(nuclei_output)
    """

    SEVERITY_MAP = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFORMATIONAL,
        "unknown": Severity.UNKNOWN,
    }

    @property
    def scanner_id(self) -> str:
        """Get scanner ID."""
        return "nuclei"

    @property
    def scanner_name(self) -> str:
        """Get scanner name."""
        return "Nuclei"

    async def normalize(
        self,
        raw_output: dict[str, Any],
        context: dict[str, Any] | None = None,
    ) -> list[CanonicalFinding]:
        """Normalize Nuclei output.

        Args:
            raw_output: Nuclei output.
            context: Additional context.

        Returns:
            List of normalized findings.
        """
        findings = []

        templates = raw_output.get("templates", [])
        for template in templates:
            finding = await self._normalize_template(template, context)
            if finding:
                findings.append(finding)

        return findings

    async def _normalize_template(
        self,
        template_data: dict[str, Any],
        context: dict[str, Any] | None,
    ) -> CanonicalFinding | None:
        """Normalize template data.

        Args:
            template_data: Template data.
            context: Context.

        Returns:
            Normalized finding or None.
        """
        info = template_data.get("info", {})
        template_id = template_data.get("id", "")
        matched_at = template_data.get("matched-at", "")
        name = info.get("name", template_id)
        description = info.get("description", "")
        severity_str = info.get("severity", "unknown")

        # Create evidence
        evidence = VulnEvidence(
            evidence_type="vulnerability",
            description=f"Vulnerability detected: {name}",
            raw_data=str(template_data),
            structured_data=template_data,
            source="nuclei",
            vulnerability_id=template_id,
            payload=template_data.get("payload", ""),
            matcher_name=template_data.get("matcher-name", ""),
            curl_command=template_data.get("curl-command", ""),
        )

        # Create references
        references = self._create_references(info)

        # Create remediation
        remediation = self._create_remediation(info)

        # Extract CVE and CWE IDs
        cve_ids = self._extract_cve_ids(info)
        cwe_ids = self._extract_cwe_ids(info)

        return CanonicalFinding(
            finding_id=str(uuid.uuid4()),
            scanner_id=self.scanner_id,
            title=name,
            description=description,
            severity=self.SEVERITY_MAP.get(severity_str, Severity.UNKNOWN),
            confidence=Confidence.CONFIRMED,
            category=info.get("classification", {}).get("category", "vulnerability"),
            evidence=[evidence],
            references=references,
            cve_ids=cve_ids,
            cwe_ids=cwe_ids,
            url=matched_at,
            remediation=remediation,
            tags=info.get("tags", []),
            raw_metadata=template_data,
            scanner_finding_id=template_id,
        )

    def _create_references(self, info: dict[str, Any]) -> list[Reference]:
        """Create references from info.

        Args:
            info: Template info.

        Returns:
            List of references.
        """
        references = []

        # Classification references
        classification = info.get("classification", {})

        # CVE references
        cve_id = classification.get("cve-id")
        if cve_id:
            references.append(CVEReference(
                value=cve_id,
                cvss_score=classification.get("cvss-score"),
                cvss_vector=classification.get("cvss-metrics", ""),
            ))

        # CWE references
        cwe_id = classification.get("cwe-id")
        if cwe_id:
            references.append(CWEReference(
                value=cwe_id,
                cwe_id=cwe_id,
            ))

        # Reference URLs
        ref_urls = info.get("reference", [])
        for url in ref_urls:
            references.append(Reference(
                reference_type=ReferenceType.OTHER,
                url=url,
                source="nuclei",
            ))

        return references

    def _create_remediation(self, info: dict[str, Any]) -> list[Remediation]:
        """Create remediation from info.

        Args:
            info: Template info.

        Returns:
            List of remediation.
        """
        remediation = []

        # Add reference-based remediation
        ref_urls = info.get("reference", [])
        if ref_urls:
            remediation.append(Remediation(
                description="Refer to vendor documentation for remediation steps",
                url=ref_urls[0] if ref_urls else "",
            ))

        return remediation

    def _extract_cve_ids(self, info: dict[str, Any]) -> list[str]:
        """Extract CVE IDs.

        Args:
            info: Template info.

        Returns:
            List of CVE IDs.
        """
        cve_ids = []
        classification = info.get("classification", {})

        cve_id = classification.get("cve-id")
        if cve_id:
            cve_ids.append(cve_id)

        return cve_ids

    def _extract_cwe_ids(self, info: dict[str, Any]) -> list[str]:
        """Extract CWE IDs.

        Args:
            info: Template info.

        Returns:
            List of CWE IDs.
        """
        cwe_ids = []
        classification = info.get("classification", {})

        cwe_id = classification.get("cwe-id")
        if cwe_id:
            cwe_ids.append(cwe_id)

        return cwe_ids

    def supports_output(self, raw_output: dict[str, Any]) -> bool:
        """Check if adapter supports output.

        Args:
            raw_output: Raw output.

        Returns:
            True if supported.
        """
        return "templates" in raw_output
