"""Scanner Targets for Sentinel SIEM.

Target handling utilities.
"""

from app.scanners.targets.resolver import TargetResolver, TargetExpander
from app.scanners.targets.validator import TargetValidator
from app.scanners.targets.expansion import (
    TargetExpansionRule,
    TargetExpander,
    expand_cidr,
    expand_multiple_hosts,
    expand_domain_to_subdomains,
)

__all__ = [
    # Resolver
    "TargetResolver",
    # Validator
    "TargetValidator",
    # Expansion
    "TargetExpansionRule",
    "TargetExpander",
    "expand_cidr",
    "expand_multiple_hosts",
    "expand_domain_to_subdomains",
]
