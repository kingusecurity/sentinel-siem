"""Nikto Adapter for Sentinel SIEM.

Adapter for normalizing Nikto scanner output.
"""

from __future__ import annotations

import uuid
from typing import Any

from app.normalization.adapters.base import BaseAdapter
from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.normalization.canonical.confidence import Confidence
from app.normalization.canonical.evidence import HttpEvidence
from app.normalization.canonical.reference import Reference, ReferenceType
from app.normalization.canonical.asset import Asset, AssetType


class NiktoAdapter(BaseAdapter):
    """Nikto scanner adapter.

    Normalizes Nikto output to canonical findings.

    Example:
        adapter = NiktoAdapter()
        findings = await adapter.normalize(nikto_output)
    """

    @property
    def scanner_id(self) -> str:
        """Get scanner ID."""
        return "nikto"

    @property
    def scanner_name(self) -> str:
        """Get scanner name."""
        return "Nikto"

    async def normalize(
        self,
        raw_output: dict[str, Any],
        context: dict[str, Any] | None = None,
    ) -> list[CanonicalFinding]:
        """Normalize Nikto output.

        Args:
            raw_output: Nikto output.
            context: Additional context.

        Returns:
            List of normalized findings.
        """
        findings = []

        vulnerabilities = raw_output.get("vulnerabilities", [])
        host = raw_output.get("host", "")
        port = raw_output.get("port", 80)

        for vuln_data in vulnerabilities:
            finding = self._normalize_vulnerability(vuln_data, host, port, context)
            if finding:
                findings.append(finding)

        return findings

    def _normalize_vulnerability(
        self,
        vuln_data: dict[str, Any],
        host: str,
        port: int,
        context: dict[str, Any] | None,
    ) -> CanonicalFinding | None:
        """Normalize vulnerability data.

        Args:
            vuln_data: Vulnerability data.
            host: Host.
            port: Port.
            context: Context.

        Returns:
            Normalized finding or None.
        """
        osvdb_id = vuln_data.get("osvdbid", "")
        msg = vuln_data.get("msg", "")
        method = vuln_data.get("method", "GET")
        url = vuln_data.get("url", "")

        if not msg:
            return None

        # Create evidence
        evidence = HttpEvidence(
            evidence_type="web_vulnerability",
            description=msg,
            raw_data=str(vuln_data),
            structured_data=vuln_data,
            source="nikto",
            method=method,
            url=url,
            status_code=vuln_data.get("status", 200),
        )

        # Create references
        references = []
        if osvdb_id:
            references.append(Reference(
                reference_type=ReferenceType.OTHER,
                value=f"OSVDB-{osvdb_id}",
                source="nikto",
            ))

        return CanonicalFinding(
            finding_id=str(uuid.uuid4()),
            scanner_id=self.scanner_id,
            title=msg,
            description=msg,
            severity=Severity.MEDIUM,
            confidence=Confidence.PROBABLE,
            category="web_vulnerability",
            evidence=[evidence],
            references=references,
            affected_port=port,
            protocol="http",
            url=url,
            tags=["web_vulnerability", "nikto"],
            raw_metadata=vuln_data,
        )

    def supports_output(self, raw_output: dict[str, Any]) -> bool:
        """Check if adapter supports output.

        Args:
            raw_output: Raw output.

        Returns:
            True if supported.
        """
        return "vulnerabilities" in raw_output or "host" in raw_output
