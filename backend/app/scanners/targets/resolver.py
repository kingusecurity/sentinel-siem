"""Resolver for Sentinel SIEM.

Target resolution utilities.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any

import structlog

from app.scanners.core.context import ScannerTarget

logger = structlog.get_logger()


class TargetResolver:
    """Target resolver.

    Resolves targets to addresses.

    Example:
        resolver = TargetResolver()
        resolved = await resolver.resolve(target)
    """

    async def resolve(self, target: ScannerTarget) -> list[str]:
        """Resolve target to addresses.

        Args:
            target: Target to resolve.

        Returns:
            List of resolved addresses.
        """
        if target.target_type == "single_host":
            return await self._resolve_single_host(target)
        elif target.target_type == "cidr":
            return await self._resolve_cidr(target)
        elif target.target_type == "domain":
            return await self._resolve_domain(target)
        elif target.target_type == "subdomain":
            return await self._resolve_subdomain(target)
        elif target.target_type == "multiple_hosts":
            return await self._resolve_multiple_hosts(target)
        else:
            return [target.address]

    async def _resolve_single_host(self, target: ScannerTarget) -> list[str]:
        """Resolve single host.

        Args:
            target: Target.

        Returns:
            List of addresses.
        """
        address = target.address

        # Check if already IP
        try:
            ipaddress.ip_address(address)
            return [address]
        except ValueError:
            pass

        # Resolve hostname
        try:
            result = await socket.getaddrinfo(address, None)
            ips = list(set(r[4][0] for r in result))
            return ips
        except socket.gaierror as e:
            logger.warning(
                "resolution_failed",
                address=address,
                error=str(e),
            )
            return [address]

    async def _resolve_cidr(self, target: ScannerTarget) -> list[str]:
        """Resolve CIDR to list of IPs.

        Args:
            target: Target.

        Returns:
            List of IP addresses.
        """
        try:
            network = ipaddress.ip_network(target.address, strict=False)
            # Return first and last (skip network and broadcast for /24 and larger)
            if network.prefixlen < 31:
                hosts = list(network.hosts())
                return [str(h) for h in hosts[:1000]]  # Limit to 1000
            else:
                return [str(h) for h in network.hosts()]
        except ValueError as e:
            logger.warning(
                "cidr_parse_failed",
                address=target.address,
                error=str(e),
            )
            return [target.address]

    async def _resolve_domain(self, target: ScannerTarget) -> list[str]:
        """Resolve domain to IPs.

        Args:
            target: Target.

        Returns:
            List of IP addresses.
        """
        try:
            result = await socket.getaddrinfo(target.address, None)
            ips = list(set(r[4][0] for r in result))
            return ips
        except socket.gaierror as e:
            logger.warning(
                "domain_resolution_failed",
                domain=target.address,
                error=str(e),
            )
            return []

    async def _resolve_subdomain(self, target: ScannerTarget) -> list[str]:
        """Resolve subdomain.

        Args:
            target: Target.

        Returns:
            List of addresses.
        """
        # For subdomains, just return the address
        return [target.address]

    async def _resolve_multiple_hosts(self, target: ScannerTarget) -> list[str]:
        """Resolve multiple hosts.

        Args:
            target: Target.

        Returns:
            List of addresses.
        """
        addresses = []
        for host in target.address.split(","):
            host = host.strip()
            if host:
                resolved = await self._resolve_single_host(
                    ScannerTarget(address=host, target_type="single_host")
                )
                addresses.extend(resolved)
        return addresses


class TargetExpander:
    """Target expander.

    Expands targets based on rules.

    Example:
        expander = TargetExpander()
        expanded = await expander.expand(targets)
    """

    def __init__(self) -> None:
        """Initialize expander."""
        self._expanders: dict[str, Any] = {}

    def add_expander(self, target_type: str, expander: Any) -> None:
        """Add expander for target type.

        Args:
            target_type: Target type.
            expander: Expander function.
        """
        self._expanders[target_type] = expander

    async def expand(self, targets: list[ScannerTarget]) -> list[ScannerTarget]:
        """Expand targets.

        Args:
            targets: Targets to expand.

        Returns:
            Expanded targets.
        """
        expanded = []

        for target in targets:
            expander = self._expanders.get(target.target_type)
            if expander:
                try:
                    if asyncio.iscoroutinefunction(expander):
                        new_targets = await expander(target)
                    else:
                        new_targets = expander(target)
                    expanded.extend(new_targets)
                except Exception as e:
                    logger.error(
                        "expansion_error",
                        target_id=target.id,
                        error=str(e),
                    )
                    expanded.append(target)
            else:
                expanded.append(target)

        return expanded


# Import asyncio
import asyncio
