"""CVE Mapper for Sentinel SIEM.

CVE identifier normalization and validation.
"""

from __future__ import annotations

import re
from datetime import datetime, date

import structlog

logger = structlog.get_logger()


class CVEMapper:
    """CVE mapper.

    Validates and normalizes CVE identifiers.

    Example:
        mapper = CVEMapper()
        is_valid = mapper.validate("CVE-2021-44228")
    """

    CVE_PATTERN = re.compile(r"^CVE-(\d{4})-(\d{4,})$", re.IGNORECASE)

    def validate(self, cve_id: str) -> bool:
        """Validate CVE identifier.

        Args:
            cve_id: CVE identifier.

        Returns:
            True if valid format.
        """
        if not cve_id:
            return False

        return bool(self.CVE_PATTERN.match(cve_id.upper()))

    def normalize(self, cve_id: str) -> str | None:
        """Normalize CVE identifier.

        Args:
            cve_id: CVE identifier.

        Returns:
            Normalized CVE ID or None if invalid.
        """
        if not cve_id:
            return None

        match = self.CVE_PATTERN.match(cve_id)
        if not match:
            return None

        year = match.group(1)
        sequence = match.group(2)

        return f"CVE-{year}-{sequence.zfill(4)}"

    def extract_year(self, cve_id: str) -> int | None:
        """Extract year from CVE ID.

        Args:
            cve_id: CVE identifier.

        Returns:
            Year or None.
        """
        match = self.CVE_PATTERN.match(cve_id)
        if not match:
            return None

        return int(match.group(1))

    def extract_sequence(self, cve_id: str) -> int | None:
        """Extract sequence number from CVE ID.

        Args:
            cve_id: CVE identifier.

        Returns:
            Sequence number or None.
        """
        match = self.CVE_PATTERN.match(cve_id)
        if not match:
            return None

        return int(match.group(2))

    def is_recent(self, cve_id: str, years: int = 2) -> bool:
        """Check if CVE is recent.

        Args:
            cve_id: CVE identifier.
            years: Number of years to consider recent.

        Returns:
            True if CVE is within specified years.
        """
        year = self.extract_year(cve_id)
        if year is None:
            return False

        current_year = datetime.now().year
        return (current_year - year) <= years

    def sort_by_severity(
        self,
        cve_ids: list[str],
        severity_map: dict[str, int] | None = None,
    ) -> list[str]:
        """Sort CVE IDs by severity.

        Args:
            cve_ids: List of CVE IDs.
            severity_map: Mapping of CVE IDs to severity scores.

        Returns:
            Sorted list of CVE IDs.
        """
        if not severity_map:
            return sorted(cve_ids, reverse=True)

        return sorted(
            cve_ids,
            key=lambda x: severity_map.get(x, 0),
            reverse=True,
        )

    def get_url(self, cve_id: str) -> str | None:
        """Get NVD URL for CVE.

        Args:
            cve_id: CVE identifier.

        Returns:
            NVD URL or None.
        """
        if not self.validate(cve_id):
            return None

        return f"https://nvd.nist.gov/vuln/detail/{cve_id.upper()}"
