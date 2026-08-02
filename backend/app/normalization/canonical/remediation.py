"""Remediation Model for Sentinel SIEM.

Canonical remediation definitions.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class RemediationType(str, Enum):
    """Remediation types."""

    PATCH = "patch"
    CONFIGURATION = "configuration"
    WORKAROUND = "workaround"
    UPGRADE = "upgrade"
    REMOVE = "remove"
    REPLACE = "replace"
    CUSTOM = "custom"


class RemediationEffort(str, Enum):
    """Remediation effort levels."""

    TRIVIAL = "trivial"
    EASY = "easy"
    MODERATE = "moderate"
    DIFFICULT = "difficult"
    COMPLEX = "complex"


@dataclass(frozen=True)
class Remediation:
    """Immutable remediation record.

    Remediation guidance for a finding.

    Attributes:
        remediation_id: Unique remediation identifier.
        remediation_type: Type of remediation.
        effort: Effort level.
        description: Remediation description.
        steps: Remediation steps.
        command: Remediation command.
        url: Reference URL.
        impact: Impact of remediation.
    """

    remediation_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    remediation_type: RemediationType = RemediationType.CUSTOM
    effort: RemediationEffort = RemediationEffort.MODERATE
    description: str = ""
    steps: list[str] = field(default_factory=list)
    command: str = ""
    url: str = ""
    impact: str = ""

    @property
    def has_command(self) -> bool:
        """Check if has remediation command."""
        return bool(self.command)

    @property
    def has_steps(self) -> bool:
        """Check if has remediation steps."""
        return bool(self.steps)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "remediation_id": self.remediation_id,
            "remediation_type": self.remediation_type.value,
            "effort": self.effort.value,
            "description": self.description,
            "steps": self.steps,
            "command": self.command,
            "url": self.url,
            "impact": self.impact,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Remediation:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            Remediation instance.
        """
        return cls(
            remediation_id=data.get("remediation_id", str(uuid.uuid4())),
            remediation_type=RemediationType(data.get("remediation_type", "custom")),
            effort=RemediationEffort(data.get("effort", "moderate")),
            description=data.get("description", ""),
            steps=data.get("steps", []),
            command=data.get("command", ""),
            url=data.get("url", ""),
            impact=data.get("impact", ""),
        )


@dataclass(frozen=True)
class PatchRemediation(Remediation):
    """Patch-based remediation."""

    vendor: str = ""
    patch_id: str = ""
    affected_versions: list[str] = field(default_factory=list)
    fixed_version: str = ""

    def __post_init__(self) -> None:
        """Set remediation type."""
        object.__setattr__(self, 'remediation_type', RemediationType.PATCH)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        base = super().to_dict()
        base.update({
            "vendor": self.vendor,
            "patch_id": self.patch_id,
            "affected_versions": self.affected_versions,
            "fixed_version": self.fixed_version,
        })
        return base


@dataclass(frozen=True)
class ConfigurationRemediation(Remediation):
    """Configuration-based remediation."""

    config_file: str = ""
    setting_name: str = ""
    current_value: str = ""
    recommended_value: str = ""

    def __post_init__(self) -> None:
        """Set remediation type."""
        object.__setattr__(self, 'remediation_type', RemediationType.CONFIGURATION)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        base = super().to_dict()
        base.update({
            "config_file": self.config_file,
            "setting_name": self.setting_name,
            "current_value": self.current_value,
            "recommended_value": self.recommended_value,
        })
        return base
