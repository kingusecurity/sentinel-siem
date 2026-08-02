"""ZAP Adapter for Sentinel SIEM.

Adapter for normalizing OWASP ZAP scanner output.
"""

from __future__ import annotations

import uuid
from typing import Any

from app.normalization.adapters.base import BaseAdapter
from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.normalization.canonical.confidence import Confidence
from app.normalization.canonical.evidence import HttpEvidence
from app.normalization.canonical.reference import (
    Reference,
    ReferenceType,
    CWEReference,
)
from app.normalization.canonical.asset import Asset, AssetType


class ZapAdapter(BaseAdapter):
    """OWASP ZAP scanner adapter.

    Normalizes ZAP output to canonical findings.

    Example:
        adapter = ZapAdapter()
        findings = await adapter.normalize(zap_output)
    """

    SEVERITY_MAP = {
        "High": Severity.HIGH,
        "Medium": Severity.MEDIUM,
        "Low": Severity.LOW,
        "Informational": Severity.INFORMATIONAL,
        "3": Severity.HIGH,
        "2": Severity.MEDIUM,
        "1": Severity.LOW,
        "0": Severity.INFORMATIONAL,
    }

    @property
    def scanner_id(self) -> str:
        """Get scanner ID."""
        return "owasp_zap"

    @property
    def scanner_name(self) -> str:
        """Get scanner name."""
        return "OWASP ZAP"

    async def normalize(
        self,
        raw_output: dict[str, Any],
        context: dict[str, Any] | None = None,
    ) -> list[CanonicalFinding]:
        """Normalize ZAP output.

        Args:
            raw_output: ZAP output.
            context: Additional context.

        Returns:
            List of normalized findings.
        """
        findings = []

        alerts = raw_output.get("alerts", [])
        for alert_data in alerts:
            finding = self._normalize_alert(alert_data, context)
            if finding:
                findings.append(finding)

        return findings

    def _normalize_alert(
        self,
        alert_data: dict[str, Any],
        context: dict[str, Any] | None,
    ) -> CanonicalFinding | None:
        """Normalize alert data.

        Args:
            alert_data: Alert data.
            context: Context.

        Returns:
            Normalized finding or None.
        """
        alert_type = alert_data.get("type", "")
        name = alert_data.get("name", alert_type)
        description = alert_data.get("description", "")
        severity_str = alert_data.get("risk", "Medium")
        url = alert_data.get("url", "")
        param = alert_data.get("param", "")
        evidence = alert_data.get("evidence", "")
        cwe_id = alert_data.get("cweid", "")

        if not name:
            return None

        # Create evidence
        http_evidence = HttpEvidence(
            evidence_type="web_alert",
            description=evidence or description,
            raw_data=str(alert_data),
            structured_data=alert_data,
            source="owasp_zap",
            url=url,
        )

        # Create references
        references = []
        if cwe_id:
            references.append(CWEReference(
                value=f"CWE-{cwe_id}",
                cwe_id=f"CWE-{cwe_id}",
            ))

        return CanonicalFinding(
            finding_id=str(uuid.uuid4()),
            scanner_id=self.scanner_id,
            title=name,
            description=description,
            severity=self.SEVERITY_MAP.get(severity_str, Severity.MEDIUM),
            confidence=Confidence.PROBABLE,
            category="web_vulnerability",
            evidence=[http_evidence],
            references=references,
            cwe_ids=[f"CWE-{cwe_id}"] if cwe_id else [],
            url=url,
            tags=["web_vulnerability", "owasp_zap"],
            raw_metadata=alert_data,
        )

    def supports_output(self, raw_output: dict[str, Any]) -> bool:
        """Check if adapter supports output.

        Args:
            raw_output: Raw output.

        Returns:
            True if supported.
        """
        return "alerts" in raw_output or "site" in raw_output
