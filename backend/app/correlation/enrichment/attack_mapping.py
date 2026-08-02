"""Attack Mapping Enricher for Sentinel SIEM Correlation Engine.

MITRE ATT&CK mapping enrichment.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.correlation.models.correlated_finding import CorrelatedFinding

logger = structlog.get_logger()


# CWE to ATT&CK technique mapping
CWE_TO_ATTACK: dict[str, list[str]] = {
    "CWE-79": ["T1189", "T1059.007"],  # XSS
    "CWE-89": ["T1190", "T1059.004"],  # SQL Injection
    "CWE-22": ["T1083"],  # Path Traversal
    "CWE-287": ["T1078", "T1133"],  # Authentication Bypass
    "CWE-306": ["T1078"],  # Missing Auth
    "CWE-352": ["T1189"],  # CSRF
    "CWE-502": ["T1203"],  # Deserialization
    "CWE-601": ["T1189"],  # Open Redirect
    "CWE-798": ["T1078"],  # Hard-coded Credentials
    "CWE-862": ["T1078"],  # Missing Authorization
    "CWE-918": ["T1190"],  # SSRF
    "CWE-943": ["T1190"],  # SQL Injection
}

# Service to ATT&CK technique mapping
SERVICE_TO_ATTACK: dict[str, list[str]] = {
    "ssh": ["T1021.004"],
    "rdp": ["T1021.001"],
    "smb": ["T1021.002"],
    "winrm": ["T1021.006"],
    "http": ["T1071.001"],
    "https": ["T1071.001"],
    "dns": ["T1071.004"],
    "smtp": ["T1071.003"],
    "ftp": ["T1071.002"],
}


class AttackMappingEnricher:
    """ATT&CK mapping enricher.

    Enriches findings with MITRE ATT&CK mappings.

    Example:
        enricher = AttackMappingEnricher()
        enriched = await enricher.enrich(finding)
    """

    async def enrich(self, finding: CorrelatedFinding) -> CorrelatedFinding:
        """Enrich finding with ATT&CK mappings.

        Args:
            finding: Finding to enrich.

        Returns:
            Enriched finding.
        """
        if finding.attack_techniques is None:
            finding.attack_techniques = []

        # Map CWE to ATT&CK
        for cwe_id in finding.cwe_ids:
            techniques = CWE_TO_ATTACK.get(cwe_id, [])
            for technique in techniques:
                if technique not in finding.attack_techniques:
                    finding.attack_techniques.append(technique)

        # Map service to ATT&CK
        if finding.affected_service:
            techniques = SERVICE_TO_ATTACK.get(finding.affected_service.lower(), [])
            for technique in techniques:
                if technique not in finding.attack_techniques:
                    finding.attack_techniques.append(technique)

        # Add ATT&CK tag
        if finding.attack_techniques and "attack" not in finding.tags:
            finding.tags.append("attack")

        return finding
