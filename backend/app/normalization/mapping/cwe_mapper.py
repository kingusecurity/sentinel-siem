"""CWE Mapper for Sentinel SIEM.

CWE identifier normalization and validation.
"""

from __future__ import annotations

import re

import structlog

logger = structlog.get_logger()


class CWEMapper:
    """CWE mapper.

    Validates and normalizes CWE identifiers.

    Example:
        mapper = CWEMapper()
        is_valid = mapper.validate("CWE-79")
    """

    CWE_PATTERN = re.compile(r"^CWE-(\d+)$", re.IGNORECASE)

    # Common CWE mappings
    COMMON_CWES: dict[int, str] = {
        79: "Cross-site Scripting (XSS)",
        89: "SQL Injection",
        90: "LDAP Injection",
        94: "Code Injection",
        95: "Eval Injection",
        116: "Improper Encoding or Escaping of Output",
        200: "Exposure of Sensitive Information",
        209: "Information Exposure Through Error Messages",
        22: "Path Traversal",
        287: "Improper Authentication",
        306: "Missing Authentication for Critical Function",
        311: "Missing Encryption of Sensitive Data",
        319: "Cleartext Transmission of Sensitive Information",
        327: "Use of a Broken or Risky Cryptographic Algorithm",
        352: "Cross-Site Request Forgery (CSRF)",
        377: "Insecure Temporary File",
        400: "Uncontrolled Resource Consumption",
        434: "Unrestricted Upload of File with Dangerous Type",
        502: "Deserialization of Untrusted Data",
        601: "Open Redirect",
        611: "Improper Restriction of XML External Entity Reference",
        682: "Incorrect Calculation",
        732: "Incorrect Permission Assignment for Critical Resource",
        770: "Allocation of Resources Without Limits or Throttling",
        798: "Use of Hard-coded Credentials",
        862: "Missing Authorization",
        918: "Server-Side Request Forgery (SSRF)",
        917: "Expression Language Injection",
        943: "Improper Neutralization of Special Elements in Data Query Logic",
        1188: "Insecure Default Initialization of Resource",
        1200: "Improper Handling of Lack of Integrity Check",
        1321: "Prototype Pollution",
        1384: "Improper Handling of Insufficient Entropy",
    }

    # CWE categories
    CWE_CATEGORIES: dict[int, str] = {
        79: "injection",
        89: "injection",
        90: "injection",
        94: "injection",
        95: "injection",
        200: "information_exposure",
        209: "information_exposure",
        22: "path_traversal",
        287: "authentication",
        306: "authentication",
        311: "cryptographic",
        319: "cryptographic",
        327: "cryptographic",
        352: "csrf",
        502: "deserialization",
        601: "redirect",
        611: "xml",
        732: "permission",
        798: "authentication",
        862: "authorization",
        917: "injection",
        918: "ssrf",
        943: "injection",
    }

    def validate(self, cwe_id: str) -> bool:
        """Validate CWE identifier.

        Args:
            cwe_id: CWE identifier.

        Returns:
            True if valid format.
        """
        if not cwe_id:
            return False

        return bool(self.CWE_PATTERN.match(cwe_id.upper()))

    def normalize(self, cwe_id: str) -> str | None:
        """Normalize CWE identifier.

        Args:
            cwe_id: CWE identifier.

        Returns:
            Normalized CWE ID or None if invalid.
        """
        if not cwe_id:
            return None

        match = self.CWE_PATTERN.match(cwe_id)
        if not match:
            return None

        number = match.group(1)

        return f"CWE-{number}"

    def extract_number(self, cwe_id: str) -> int | None:
        """Extract number from CWE ID.

        Args:
            cwe_id: CWE identifier.

        Returns:
            CWE number or None.
        """
        match = self.CWE_PATTERN.match(cwe_id)
        if not match:
            return None

        return int(match.group(1))

    def get_name(self, cwe_id: str) -> str | None:
        """Get name for CWE ID.

        Args:
            cwe_id: CWE identifier.

        Returns:
            CWE name or None.
        """
        number = self.extract_number(cwe_id)
        if number is None:
            return None

        return self.COMMON_CWES.get(number)

    def get_category(self, cwe_id: str) -> str | None:
        """Get category for CWE ID.

        Args:
            cwe_id: CWE identifier.

        Returns:
            CWE category or None.
        """
        number = self.extract_number(cwe_id)
        if number is None:
            return None

        return self.CWE_CATEGORIES.get(number)

    def get_url(self, cwe_id: str) -> str | None:
        """Get MITRE URL for CWE.

        Args:
            cwe_id: CWE identifier.

        Returns:
            MITRE URL or None.
        """
        if not self.validate(cwe_id):
            return None

        number = self.extract_number(cwe_id)
        return f"https://cwe.mitre.org/data/definitions/{number}.html"

    def is_injection(self, cwe_id: str) -> bool:
        """Check if CWE is injection type.

        Args:
            cwe_id: CWE identifier.

        Returns:
            True if injection CWE.
        """
        category = self.get_category(cwe_id)
        return category == "injection"

    def is_authentication(self, cwe_id: str) -> bool:
        """Check if CWE is authentication type.

        Args:
            cwe_id: CWE identifier.

        Returns:
            True if authentication CWE.
        """
        category = self.get_category(cwe_id)
        return category == "authentication"
