"""Expansion for Sentinel SIEM.

Target expansion utilities.
"""

from __future__ import annotations

import ipaddress
from typing import Any

import structlog

from app.scanners.core.context import ScannerTarget

logger = structlog.get_logger()


class TargetExpansionRule:
    """Target expansion rule."""

    def __init__(
        self,
        source_type: str,
        target_type: str,
        expand_func: Any,
        description: str = "",
    ) -> None:
        """Initialize rule.

        Args:
            source_type: Source target type.
            target_type: Expanded target type.
            expand_func: Expansion function.
            description: Rule description.
        """
        self.source_type = source_type
        self.target_type = target_type
        self.expand_func = expand_func
        self.description = description


class TargetExpander:
    """Target expander.

    Expands targets based on rules.

    Example:
        expander = TargetExpander()
        expander.add_rule(
            TargetExpansionRule(
                source_type="cidr",
                target_type="single_host",
                expand_func=expand_cidr,
            )
        )
        expanded = await expander.expand(targets)
    """

    def __init__(self) -> None:
        """Initialize expander."""
        self._rules: list[TargetExpansionRule] = []

    def add_rule(self, rule: TargetExpansionRule) -> None:
        """Add expansion rule.

        Args:
            rule: Expansion rule.
        """
        self._rules.append(rule)

    def remove_rule(self, source_type: str, target_type: str) -> bool:
        """Remove expansion rule.

        Args:
            source_type: Source type.
            target_type: Target type.

        Returns:
            True if removed.
        """
        for i, rule in enumerate(self._rules):
            if rule.source_type == source_type and rule.target_type == target_type:
                self._rules.pop(i)
                return True
        return False

    async def expand(self, targets: list[ScannerTarget]) -> list[ScannerTarget]:
        """Expand targets.

        Args:
            targets: Targets to expand.

        Returns:
            Expanded targets.
        """
        expanded = []

        for target in targets:
            target_expanded = await self._expand_target(target)
            expanded.extend(target_expanded)

        return expanded

    async def _expand_target(self, target: ScannerTarget) -> list[ScannerTarget]:
        """Expand single target.

        Args:
            target: Target to expand.

        Returns:
            List of expanded targets.
        """
        applicable_rules = [
            rule for rule in self._rules
            if rule.source_type == target.target_type
        ]

        if not applicable_rules:
            return [target]

        expanded = []
        for rule in applicable_rules:
            try:
                if callable(rule.expand_func):
                    import asyncio
                    if asyncio.iscoroutinefunction(rule.expand_func):
                        new_targets = await rule.expand_func(target)
                    else:
                        new_targets = rule.expand_func(target)
                    expanded.extend(new_targets)
            except Exception as e:
                logger.error(
                    "expansion_error",
                    target_id=target.id,
                    rule=rule.description,
                    error=str(e),
                )
                expanded.append(target)

        return expanded


def expand_cidr(target: ScannerTarget) -> list[ScannerTarget]:
    """Expand CIDR to individual hosts.

    Args:
        target: CIDR target.

    Returns:
        List of host targets.
    """
    try:
        network = ipaddress.ip_network(target.address, strict=False)
        hosts = list(network.hosts())

        # Limit to reasonable number
        if len(hosts) > 1000:
            hosts = hosts[:1000]

        return [
            ScannerTarget(
                address=str(host),
                target_type="single_host",
                port_range=target.port_range,
                metadata=target.metadata,
                config=target.config,
                priority=target.priority,
                group=target.group,
            )
            for host in hosts
        ]
    except ValueError:
        return [target]


def expand_multiple_hosts(target: ScannerTarget) -> list[ScannerTarget]:
    """Expand comma-separated hosts.

    Args:
        target: Multiple hosts target.

    Returns:
        List of single host targets.
    """
    hosts = [h.strip() for h in target.address.split(",") if h.strip()]

    return [
        ScannerTarget(
            address=host,
            target_type="single_host",
            port_range=target.port_range,
            metadata=target.metadata,
            config=target.config,
            priority=target.priority,
            group=target.group,
        )
        for host in hosts
    ]


def expand_domain_to_subdomains(
    target: ScannerTarget,
    subdomains: list[str] | None = None,
) -> list[ScannerTarget]:
    """Expand domain to subdomains.

    Args:
        target: Domain target.
        subdomains: List of subdomains.

    Returns:
        List of subdomain targets.
    """
    if not subdomains:
        subdomains = ["www", "mail", "ftp", "api", "admin"]

    return [
        ScannerTarget(
            address=f"{sub}.{target.address}",
            target_type="subdomain",
            port_range=target.port_range,
            metadata=target.metadata,
            config=target.config,
            priority=target.priority,
            group=target.group,
        )
        for sub in subdomains
    ]
