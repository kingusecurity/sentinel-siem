"""Normalization for Sentinel SIEM.

Result normalization utilities.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.scanners.core.result import ScannerResult, Finding, FindingSeverity, ResultStatus

logger = structlog.get_logger()


class ResultNormalizer:
    """Result normalizer.

    Normalizes scanner results to common format.

    Example:
        normalizer = ResultNormalizer()
        normalized = normalizer.normalize(raw_result, scanner_type="nmap")
    """

    SEVERITY_MAP = {
        "critical": FindingSeverity.CRITICAL,
        "high": FindingSeverity.HIGH,
        "medium": FindingSeverity.MEDIUM,
        "low": FindingSeverity.LOW,
        "info": FindingSeverity.INFORMATIONAL,
        "informational": FindingSeverity.INFORMATIONAL,
        "unknown": FindingSeverity.UNKNOWN,
    }

    def normalize(
        self,
        raw_result: dict[str, Any],
        scanner_type: str,
        execution_id: str,
    ) -> ScannerResult:
        """Normalize raw result.

        Args:
            raw_result: Raw scanner output.
            scanner_type: Scanner type.
            execution_id: Execution ID.

        Returns:
            Normalized result.
        """
        # Get normalizer for scanner type
        normalizer = self._get_normalizer(scanner_type)
        if normalizer:
            return normalizer(raw_result, execution_id)

        # Default normalization
        return self._default_normalize(raw_result, scanner_type, execution_id)

    def _get_normalizer(self, scanner_type: str) -> Any:
        """Get normalizer for scanner type.

        Args:
            scanner_type: Scanner type.

        Returns:
            Normalizer function or None.
        """
        normalizers = {
            "nmap": self._normalize_nmap,
            "nuclei": self._normalize_nuclei,
            "nikto": self._normalize_nikto,
            "ssl_scanner": self._normalize_ssl,
            "dns_scanner": self._normalize_dns,
        }
        return normalizers.get(scanner_type)

    def _default_normalize(
        self,
        raw_result: dict[str, Any],
        scanner_type: str,
        execution_id: str,
    ) -> ScannerResult:
        """Default normalization.

        Args:
            raw_result: Raw result.
            scanner_type: Scanner type.
            execution_id: Execution ID.

        Returns:
            Normalized result.
        """
        findings = []

        # Try to extract findings from common formats
        if "findings" in raw_result:
            for finding_data in raw_result["findings"]:
                finding = self._normalize_finding(finding_data)
                findings.append(finding)
        elif "vulnerabilities" in raw_result:
            for vuln_data in raw_result["vulnerabilities"]:
                finding = self._normalize_finding(vuln_data)
                findings.append(finding)

        return ScannerResult(
            execution_id=execution_id,
            scanner_id=scanner_type,
            status=ResultStatus.SUCCESS,
            findings=findings,
            raw_output=raw_result,
        )

    def _normalize_nmap(
        self,
        raw_result: dict[str, Any],
        execution_id: str,
    ) -> ScannerResult:
        """Normalize Nmap result.

        Args:
            raw_result: Raw Nmap output.
            execution_id: Execution ID.

        Returns:
            Normalized result.
        """
        findings = []

        # Extract hosts and ports
        hosts = raw_result.get("hosts", [])
        for host in hosts:
            ip = host.get("ip", "")
            ports = host.get("ports", [])

            for port_info in ports:
                port = port_info.get("port")
                protocol = port_info.get("protocol")
                service = port_info.get("service")
                state = port_info.get("state")

                if state == "open":
                    finding = Finding(
                        title=f"Open port: {port}/{protocol}",
                        description=f"Port {port}/{protocol} is open ({service})",
                        severity=FindingSeverity.INFORMATIONAL,
                        target=ip,
                        port=port,
                        protocol=protocol,
                        service=service,
                        category="port_scan",
                    )
                    findings.append(finding)

        return ScannerResult(
            execution_id=execution_id,
            scanner_id="nmap",
            status=ResultStatus.SUCCESS,
            findings=findings,
            raw_output=raw_result,
        )

    def _normalize_nuclei(
        self,
        raw_result: dict[str, Any],
        execution_id: str,
    ) -> ScannerResult:
        """Normalize Nuclei result.

        Args:
            raw_result: Raw Nuclei output.
            execution_id: Execution ID.

        Returns:
            Normalized result.
        """
        findings = []

        templates = raw_result.get("templates", [])
        for template in templates:
            template_id = template.get("id", "")
            severity = template.get("info", {}).get("severity", "unknown")
            name = template.get("info", {}).get("name", template_id)

            finding = Finding(
                title=name,
                description=template.get("info", {}).get("description", ""),
                severity=self._map_severity(severity),
                category="vulnerability",
                target=template.get("matched-at", ""),
                references=template.get("info", {}).get("reference", []),
                cve_id=template.get("info", {}).get("classification", {}).get("cve-id"),
                cwe_id=template.get("info", {}).get("classification", {}).get("cwe-id"),
            )
            findings.append(finding)

        return ScannerResult(
            execution_id=execution_id,
            scanner_id="nuclei",
            status=ResultStatus.SUCCESS,
            findings=findings,
            raw_output=raw_result,
        )

    def _normalize_nikto(
        self,
        raw_result: dict[str, Any],
        execution_id: str,
    ) -> ScannerResult:
        """Normalize Nikto result.

        Args:
            raw_result: Raw Nikto output.
            execution_id: Execution ID.

        Returns:
            Normalized result.
        """
        findings = []

        vulnerabilities = raw_result.get("vulnerabilities", [])
        for vuln in vulnerabilities:
            finding = Finding(
                title=vuln.get("msg", ""),
                description=vuln.get("description", ""),
                severity=FindingSeverity.MEDIUM,
                category="web_vulnerability",
                target=raw_result.get("host", ""),
                port=raw_result.get("port"),
                references=[vuln.get("osvdbid", "")],
            )
            findings.append(finding)

        return ScannerResult(
            execution_id=execution_id,
            scanner_id="nikto",
            status=ResultStatus.SUCCESS,
            findings=findings,
            raw_output=raw_result,
        )

    def _normalize_ssl(
        self,
        raw_result: dict[str, Any],
        execution_id: str,
    ) -> ScannerResult:
        """Normalize SSL scanner result.

        Args:
            raw_result: Raw SSL output.
            execution_id: Execution ID.

        Returns:
            Normalized result.
        """
        findings = []

        # Check for SSL issues
        if raw_result.get("expired"):
            findings.append(Finding(
                title="Expired SSL certificate",
                description="The SSL certificate has expired",
                severity=FindingSeverity.HIGH,
                category="ssl",
                target=raw_result.get("host", ""),
            ))

        if raw_result.get("weak_cipher"):
            findings.append(Finding(
                title="Weak cipher suite",
                description="The server supports weak cipher suites",
                severity=FindingSeverity.MEDIUM,
                category="ssl",
                target=raw_result.get("host", ""),
            ))

        return ScannerResult(
            execution_id=execution_id,
            scanner_id="ssl_scanner",
            status=ResultStatus.SUCCESS,
            findings=findings,
            raw_output=raw_result,
        )

    def _normalize_dns(
        self,
        raw_result: dict[str, Any],
        execution_id: str,
    ) -> ScannerResult:
        """Normalize DNS scanner result.

        Args:
            raw_result: Raw DNS output.
            execution_id: Execution ID.

        Returns:
            Normalized result.
        """
        findings = []

        # DNS is usually informational
        records = raw_result.get("records", {})
        for record_type, record_list in records.items():
            for record in record_list:
                finding = Finding(
                    title=f"DNS {record_type} record",
                    description=f"{record_type}: {record}",
                    severity=FindingSeverity.INFORMATIONAL,
                    category="dns",
                    target=raw_result.get("domain", ""),
                )
                findings.append(finding)

        return ScannerResult(
            execution_id=execution_id,
            scanner_id="dns_scanner",
            status=ResultStatus.SUCCESS,
            findings=findings,
            raw_output=raw_result,
        )

    def _normalize_finding(self, data: dict[str, Any]) -> Finding:
        """Normalize finding data.

        Args:
            data: Finding data.

        Returns:
            Normalized finding.
        """
        return Finding(
            title=data.get("title", data.get("name", "")),
            description=data.get("description", ""),
            severity=self._map_severity(data.get("severity", "unknown")),
            category=data.get("category", ""),
            target=data.get("target", data.get("host", "")),
            port=data.get("port"),
            protocol=data.get("protocol"),
            service=data.get("service"),
            evidence=data.get("evidence", ""),
            remediation=data.get("remediation", ""),
            references=data.get("references", []),
            cvss_score=data.get("cvss_score"),
            cvss_vector=data.get("cvss_vector"),
            cve_id=data.get("cve_id"),
            cwe_id=data.get("cwe_id"),
        )

    def _map_severity(self, severity: str) -> FindingSeverity:
        """Map severity string.

        Args:
            severity: Severity string.

        Returns:
            Finding severity.
        """
        return self.SEVERITY_MAP.get(severity.lower(), FindingSeverity.UNKNOWN)
