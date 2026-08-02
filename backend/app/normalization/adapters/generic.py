"""Generic Adapter for Sentinel SIEM.

Adapter for normalizing generic scanner output.
"""

from __future__ import annotations

import uuid
from typing import Any

from app.normalization.adapters.base import BaseAdapter
from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.normalization.canonical.confidence import Confidence
from app.normalization.canonical.evidence import Evidence
from app.normalization.canonical.reference import Reference, ReferenceType


class GenericAdapter(BaseAdapter):
    """Generic scanner adapter.

    Normalizes generic scanner output to canonical findings.

    Example:
        adapter = GenericAdapter()
        findings = await adapter.normalize(generic_output)
    """

    SEVERITY_MAP = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFORMATIONAL,
        "informational": Severity.INFORMATIONAL,
        "unknown": Severity.UNKNOWN,
    }

    @property
    def scanner_id(self) -> str:
        """Get scanner ID."""
        return "generic"

    @property
    def scanner_name(self) -> str:
        """Get scanner name."""
        return "Generic Scanner"

    async def normalize(
        self,
        raw_output: dict[str, Any],
        context: dict[str, Any] | None = None,
    ) -> list[CanonicalFinding]:
        """Normalize generic output.

        Args:
            raw_output: Generic output.
            context: Additional context.

        Returns:
            List of normalized findings.
        """
        findings = []

        # Support common output formats
        if "findings" in raw_output:
            for finding_data in raw_output["findings"]:
                finding = self._normalize_finding(finding_data, context)
                if finding:
                    findings.append(finding)
        elif "vulnerabilities" in raw_output:
            for vuln_data in raw_output["vulnerabilities"]:
                finding = self._normalize_finding(vuln_data, context)
                if finding:
                    findings.append(finding)
        elif "results" in raw_output:
            for result_data in raw_output["results"]:
                finding = self._normalize_finding(result_data, context)
                if finding:
                    findings.append(finding)

        return findings

    def _normalize_finding(
        self,
        finding_data: dict[str, Any],
        context: dict[str, Any] | None,
    ) -> CanonicalFinding | None:
        """Normalize finding data.

        Args:
            finding_data: Finding data.
            context: Context.

        Returns:
            Normalized finding or None.
        """
        title = finding_data.get("title", finding_data.get("name", ""))
        description = finding_data.get("description", "")
        severity_str = finding_data.get("severity", "unknown")
        category = finding_data.get("category", "")
        target = finding_data.get("target", finding_data.get("host", ""))
        port = finding_data.get("port")
        protocol = finding_data.get("protocol", "")
        url = finding_data.get("url", "")

        if not title:
            return None

        # Create evidence
        evidence = Evidence(
            evidence_type="scanner_finding",
            description=description or title,
            raw_data=str(finding_data),
            structured_data=finding_data,
            source="generic",
        )

        # Create references
        references = self._create_references(finding_data)

        return CanonicalFinding(
            finding_id=str(uuid.uuid4()),
            scanner_id=self.scanner_id,
            title=title,
            description=description,
            severity=self.SEVERITY_MAP.get(severity_str, Severity.UNKNOWN),
            confidence=Confidence.POSSIBLE,
            category=category,
            evidence=[evidence],
            references=references,
            cve_ids=finding_data.get("cve_ids", []),
            cwe_ids=finding_data.get("cwe_ids", []),
            cvss_score=finding_data.get("cvss_score"),
            affected_port=port,
            protocol=protocol,
            url=url,
            tags=finding_data.get("tags", []),
            raw_metadata=finding_data,
        )

    def _create_references(self, finding_data: dict[str, Any]) -> list[Reference]:
        """Create references from finding data.

        Args:
            finding_data: Finding data.

        Returns:
            List of references.
        """
        references = []

        # CVE references
        cve_ids = finding_data.get("cve_ids", [])
        for cve_id in cve_ids:
            references.append(Reference(
                reference_type=ReferenceType.CVE,
                value=cve_id,
            ))

        # CWE references
        cwe_ids = finding_data.get("cwe_ids", [])
        for cwe_id in cwe_ids:
            references.append(Reference(
                reference_type=ReferenceType.CWE,
                value=cwe_id,
            ))

        # External references
        refs = finding_data.get("references", [])
        for ref in refs:
            if isinstance(ref, str):
                references.append(Reference(
                    reference_type=ReferenceType.OTHER,
                    url=ref,
                    source="generic",
                ))

        return references

    def supports_output(self, raw_output: dict[str, Any]) -> bool:
        """Check if adapter supports output.

        Args:
            raw_output: Raw output.

        Returns:
            True if supported.
        """
        # Generic adapter supports any output
        return True
