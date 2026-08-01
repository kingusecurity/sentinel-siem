"""Scanning Ports for Sentinel SIEM.

Interfaces for security scanning operations.
No infrastructure dependencies.

Example:
    class VulnerabilityScannerPort(ABC):
        @abstractmethod
        async def scan_asset(self, asset: dict) -> list[dict]: ...
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any
from dataclasses import dataclass


@dataclass(frozen=True)
class ScanResult:
    """Result of a security scan."""

    scan_id: str
    asset_id: str
    findings: list[dict[str, Any]]
    scan_time_seconds: float
    metadata: dict[str, Any] | None = None


class VulnerabilityScannerPort(ABC):
    """Port for vulnerability scanning."""

    @abstractmethod
    async def scan_asset(self, asset: dict[str, Any]) -> ScanResult:
        """Scan an asset for vulnerabilities.

        Args:
            asset: The asset data.

        Returns:
            Scan result with findings.
        """
        ...

    @abstractmethod
    async def scan_network(self, network_range: str) -> ScanResult:
        """Scan a network range.

        Args:
            network_range: The network range to scan.

        Returns:
            Scan result with findings.
        """
        ...

    @abstractmethod
    async def scan_web_application(self, url: str) -> ScanResult:
        """Scan a web application.

        Args:
            url: The web application URL.

        Returns:
            Scan result with findings.
        """
        ...


class ComplianceScannerPort(ABC):
    """Port for compliance scanning."""

    @abstractmethod
    async def scan_compliance(
        self,
        asset: dict[str, Any],
        standard: str,
    ) -> ScanResult:
        """Scan for compliance.

        Args:
            asset: The asset data.
            standard: The compliance standard.

        Returns:
            Scan result with findings.
        """
        ...

    @abstractmethod
    async def get_compliance_standards(self) -> list[str]:
        """Get available compliance standards.

        Returns:
            List of standard names.
        """
        ...


class PortScannerPort(ABC):
    """Port for port scanning."""

    @abstractmethod
    async def scan_ports(
        self,
        target: str,
        ports: list[int] | None = None,
    ) -> ScanResult:
        """Scan ports on a target.

        Args:
            target: The target host.
            ports: Optional specific ports to scan.

        Returns:
            Scan result with open ports.
        """
        ...

    @abstractmethod
    async def get_service_info(
        self,
        target: str,
        port: int,
    ) -> dict[str, Any]:
        """Get service information for a port.

        Args:
            target: The target host.
            port: The port number.

        Returns:
            Service information.
        """
        ...
