"""Nmap Adapter for Sentinel SIEM.

Adapter for normalizing Nmap scanner output.
"""

from __future__ import annotations

import uuid
from typing import Any

from app.normalization.adapters.base import BaseAdapter
from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.normalization.canonical.confidence import Confidence
from app.normalization.canonical.evidence import PortEvidence
from app.normalization.canonical.reference import Reference, ReferenceType
from app.normalization.canonical.asset import Asset, AssetType


class NmapAdapter(BaseAdapter):
    """Nmap scanner adapter.

    Normalizes Nmap output to canonical findings.

    Example:
        adapter = NmapAdapter()
        findings = await adapter.normalize(nmap_output)
    """

    @property
    def scanner_id(self) -> str:
        """Get scanner ID."""
        return "nmap"

    @property
    def scanner_name(self) -> str:
        """Get scanner name."""
        return "Nmap"

    @property
    def supported_output_formats(self) -> list[str]:
        """Get supported output formats."""
        return ["json", "xml"]

    async def normalize(
        self,
        raw_output: dict[str, Any],
        context: dict[str, Any] | None = None,
    ) -> list[CanonicalFinding]:
        """Normalize Nmap output.

        Args:
            raw_output: Nmap output.
            context: Additional context.

        Returns:
            List of normalized findings.
        """
        findings = []

        hosts = raw_output.get("hosts", [])
        for host_data in hosts:
            host_findings = await self._normalize_host(host_data, context)
            findings.extend(host_findings)

        return findings

    async def _normalize_host(
        self,
        host_data: dict[str, Any],
        context: dict[str, Any] | None,
    ) -> list[CanonicalFinding]:
        """Normalize host data.

        Args:
            host_data: Host data.
            context: Context.

        Returns:
            List of findings.
        """
        findings = []
        ip = host_data.get("ip", "")
        hostname = host_data.get("hostname", "")
        ports = host_data.get("ports", [])

        # Create asset
        asset = Asset(
            asset_id=str(uuid.uuid4()),
            asset_type=AssetType.HOST,
            address=ip,
            hostname=hostname,
        )

        # Create findings for open ports
        for port_data in ports:
            finding = self._normalize_port(port_data, asset, context)
            if finding:
                findings.append(finding)

        return findings

    def _normalize_port(
        self,
        port_data: dict[str, Any],
        asset: Asset,
        context: dict[str, Any] | None,
    ) -> CanonicalFinding | None:
        """Normalize port data.

        Args:
            port_data: Port data.
            asset: Asset.
            context: Context.

        Returns:
            Normalized finding or None.
        """
        state = port_data.get("state", "")
        if state != "open":
            return None

        port = port_data.get("port", 0)
        protocol = port_data.get("protocol", "tcp")
        service = port_data.get("service", "")
        version = port_data.get("version", "")

        # Create evidence
        evidence = PortEvidence(
            evidence_type="port_scan",
            description=f"Port {port}/{protocol} is open running {service}",
            raw_data=str(port_data),
            structured_data=port_data,
            source="nmap",
            port=port,
            protocol=protocol,
            service=service,
            state=state,
            version=version,
        )

        # Determine severity based on service
        severity = self._determine_severity(service, port)

        return CanonicalFinding(
            finding_id=str(uuid.uuid4()),
            asset_id=asset.asset_id,
            scanner_id=self.scanner_id,
            title=f"Open port: {port}/{protocol} ({service})",
            description=f"Port {port}/{protocol} is open running {service} {version}".strip(),
            severity=severity,
            confidence=Confidence.CONFIRMED,
            category="port_scan",
            evidence=[evidence],
            affected_service=service,
            affected_port=port,
            protocol=protocol,
            tags=["open_port", service, protocol],
            raw_metadata=port_data,
        )

    def _determine_severity(self, service: str, port: int) -> Severity:
        """Determine severity based on service.

        Args:
            service: Service name.
            port: Port number.

        Returns:
            Severity level.
        """
        # High-risk services
        high_risk = {"ftp", "telnet", "rlogin", "rexec", "rsh"}
        if service.lower() in high_risk:
            return Severity.HIGH

        # Medium-risk services
        medium_risk = {"ssh", "smb", "netbios", "msrpc", "ldap"}
        if service.lower() in medium_risk:
            return Severity.MEDIUM

        # Default to informational
        return Severity.INFORMATIONAL

    def supports_output(self, raw_output: dict[str, Any]) -> bool:
        """Check if adapter supports output.

        Args:
            raw_output: Raw output.

        Returns:
            True if supported.
        """
        return "hosts" in raw_output or "nmaprun" in raw_output
