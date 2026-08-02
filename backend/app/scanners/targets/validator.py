"""Validator for Sentinel SIEM.

Target validation utilities.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

import structlog

from app.scanners.core.context import ScannerTarget

logger = structlog.get_logger()


class TargetValidator:
    """Target validator.

    Validates scanner targets.

    Example:
        validator = TargetValidator()
        result = validator.validate(target)
    """

    VALID_TARGET_TYPES = {
        "single_host", "multiple_hosts", "cidr", "domain",
        "subdomain", "url", "cloud_account", "kubernetes", "container",
    }

    def validate(self, target: ScannerTarget) -> dict[str, Any]:
        """Validate target.

        Args:
            target: Target to validate.

        Returns:
            Validation result.
        """
        errors = []
        warnings = []

        # Validate target type
        if target.target_type not in self.VALID_TARGET_TYPES:
            errors.append(f"Invalid target type: {target.target_type}")

        # Validate address based on type
        if target.target_type == "single_host":
            if not self._is_valid_host(target.address):
                errors.append(f"Invalid host address: {target.address}")

        elif target.target_type == "cidr":
            if not self._is_valid_cidr(target.address):
                errors.append(f"Invalid CIDR notation: {target.address}")

        elif target.target_type == "domain":
            if not self._is_valid_domain(target.address):
                errors.append(f"Invalid domain: {target.address}")

        elif target.target_type == "subdomain":
            if not self._is_valid_domain(target.address):
                errors.append(f"Invalid subdomain: {target.address}")

        elif target.target_type == "url":
            if not self._is_valid_url(target.address):
                errors.append(f"Invalid URL: {target.address}")

        elif target.target_type == "multiple_hosts":
            for host in target.address.split(","):
                host = host.strip()
                if host and not self._is_valid_host(host):
                    errors.append(f"Invalid host in list: {host}")

        # Validate port range
        if target.port_range:
            if not self._is_valid_port_range(target.port_range):
                errors.append(f"Invalid port range: {target.port_range}")

        return {
            "is_valid": len(errors) == 0,
            "errors": errors,
            "warnings": warnings,
        }

    def validate_targets(self, targets: list[ScannerTarget]) -> dict[str, Any]:
        """Validate multiple targets.

        Args:
            targets: Targets to validate.

        Returns:
            Validation result.
        """
        all_errors = []
        all_warnings = []
        valid_count = 0

        for target in targets:
            result = self.validate(target)
            if result["is_valid"]:
                valid_count += 1
            all_errors.extend(result["errors"])
            all_warnings.extend(result["warnings"])

        return {
            "is_valid": len(all_errors) == 0,
            "total": len(targets),
            "valid": valid_count,
            "invalid": len(targets) - valid_count,
            "errors": all_errors,
            "warnings": all_warnings,
        }

    def _is_valid_host(self, address: str) -> bool:
        """Check if valid host address.

        Args:
            address: Address.

        Returns:
            True if valid.
        """
        # Check IP
        try:
            ipaddress.ip_address(address)
            return True
        except ValueError:
            pass

        # Check hostname
        return self._is_valid_domain(address)

    def _is_valid_cidr(self, address: str) -> bool:
        """Check if valid CIDR notation.

        Args:
            address: Address.

        Returns:
            True if valid.
        """
        try:
            ipaddress.ip_network(address, strict=False)
            return True
        except ValueError:
            return False

    def _is_valid_domain(self, domain: str) -> bool:
        """Check if valid domain.

        Args:
            domain: Domain.

        Returns:
            True if valid.
        """
        if not domain or len(domain) > 255:
            return False

        # Simple domain validation
        pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$'
        return bool(re.match(pattern, domain))

    def _is_valid_url(self, url: str) -> bool:
        """Check if valid URL.

        Args:
            url: URL.

        Returns:
            True if valid.
        """
        return url.startswith(("http://", "https://"))

    def _is_valid_port_range(self, port_range: str) -> bool:
        """Check if valid port range.

        Args:
            port_range: Port range.

        Returns:
            True if valid.
        """
        try:
            if "-" in port_range:
                start, end = port_range.split("-")
                start_port = int(start)
                end_port = int(end)
                return 1 <= start_port <= 65535 and 1 <= end_port <= 65535
            elif "," in port_range:
                for port in port_range.split(","):
                    port = int(port.strip())
                    if not (1 <= port <= 65535):
                        return False
                return True
            else:
                port = int(port_range)
                return 1 <= port <= 65535
        except ValueError:
            return False
