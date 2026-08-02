"""Semgrep Adapter for Sentinel SIEM.

Adapter for normalizing Semgrep scanner output.
"""

from __future__ import annotations

import uuid
from typing import Any

from app.normalization.adapters.base import BaseAdapter
from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.normalization.canonical.confidence import Confidence
from app.normalization.canonical.evidence import Evidence
from app.normalization.canonical.reference import (
    Reference,
    ReferenceType,
    CWEReference,
)
from app.normalization.canonical.asset import Asset, AssetType


class SemgrepAdapter(BaseAdapter):
    """Semgrep scanner adapter.

    Normalizes Semgrep output to canonical findings.

    Example:
        adapter = SemgrepAdapter()
        findings = await adapter.normalize(semgrep_output)
    """

    SEVERITY_MAP = {
        "ERROR": Severity.HIGH,
        "WARNING": Severity.MEDIUM,
        "INFO": Severity.LOW,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
    }

    @property
    def scanner_id(self) -> str:
        """Get scanner ID."""
        return "semgrep"

    @property
    def scanner_name(self) -> str:
        """Get scanner name."""
        return "Semgrep"

    async def normalize(
        self,
        raw_output: dict[str, Any],
        context: dict[str, Any] | None = None,
    ) -> list[CanonicalFinding]:
        """Normalize Semgrep output.

        Args:
            raw_output: Semgrep output.
            context: Additional context.

        Returns:
            List of normalized findings.
        """
        findings = []

        results = raw_output.get("results", [])
        for result in results:
            finding = self._normalize_result(result, context)
            if finding:
                findings.append(finding)

        return findings

    def _normalize_result(
        self,
        result_data: dict[str, Any],
        context: dict[str, Any] | None,
    ) -> CanonicalFinding | None:
        """Normalize result data.

        Args:
            result_data: Result data.
            context: Context.

        Returns:
            Normalized finding or None.
        """
        check_id = result_data.get("check_id", "")
        message = result_data.get("message", "")
        severity_str = result_data.get("extra", {}).get("severity", "WARNING")
        metadata = result_data.get("extra", {}).get("metadata", {})
        filepath = result_data.get("extra", {}).get("filepath", "")
        line = result_data.get("extra", {}).get("line", 0)

        if not check_id:
            return None

        # Create evidence
        evidence = Evidence(
            evidence_type="code_vulnerability",
            description=message,
            raw_data=str(result_data),
            structured_data=result_data,
            source="semgrep",
        )

        # Create references
        references = self._create_references(metadata)

        # Extract CWE IDs
        cwe_ids = metadata.get("cwe", [])

        return CanonicalFinding(
            finding_id=str(uuid.uuid4()),
            scanner_id=self.scanner_id,
            title=check_id,
            description=message,
            severity=self.SEVERITY_MAP.get(severity_str, Severity.MEDIUM),
            confidence=Confidence.PROBABLE,
            category="code_vulnerability",
            evidence=[evidence],
            references=references,
            cwe_ids=cwe_ids,
            url=filepath,
            tags=["sast", "semgrep"],
            raw_metadata=result_data,
            scanner_finding_id=check_id,
        )

    def _create_references(self, metadata: dict[str, Any]) -> list[Reference]:
        """Create references from metadata.

        Args:
            metadata: Result metadata.

        Returns:
            List of references.
        """
        references = []

        # CWE references
        cwe_list = metadata.get("cwe", [])
        for cwe in cwe_list:
            references.append(CWEReference(
                value=cwe,
                cwe_id=cwe,
            ))

        # OWASP references
        owasp = metadata.get("owasp", [])
        for item in owasp:
            references.append(Reference(
                reference_type=ReferenceType.OWASP_TOP_10,
                value=item,
                source="semgrep",
            ))

        # External references
        external_refs = metadata.get("references", [])
        for url in external_refs:
            references.append(Reference(
                reference_type=ReferenceType.OTHER,
                url=url,
                source="semgrep",
            ))

        return references

    def supports_output(self, raw_output: dict[str, Any]) -> bool:
        """Check if adapter supports output.

        Args:
            raw_output: Raw output.

        Returns:
            True if supported.
        """
        return "results" in raw_output
