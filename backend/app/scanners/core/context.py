"""Context Model for Sentinel SIEM.

Scanner execution context.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


class ScannerTarget(BaseModel):
    """Scanner target definition."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    address: str
    target_type: str
    port_range: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    config: dict[str, Any] = Field(default_factory=dict)
    priority: int = 0
    group: str | None = None

    @property
    def is_url(self) -> bool:
        """Check if target is URL-based."""
        return self.target_type == "url"

    @property
    def is_network(self) -> bool:
        """Check if target is network-based."""
        return self.target_type in {"single_host", "multiple_hosts", "cidr"}

    @property
    def host_count(self) -> int:
        """Estimate host count."""
        if self.target_type == "single_host":
            return 1
        elif self.target_type == "multiple_hosts":
            return len(self.address.split(",")) if self.address else 0
        elif self.target_type == "cidr":
            if "/" in self.address:
                try:
                    prefix = int(self.address.split("/")[1])
                    return max(1, 2 ** (32 - prefix) - 2)
                except (ValueError, IndexError):
                    pass
        return 1


class ScannerConfig(BaseModel):
    """Scanner configuration."""

    scanner_id: str
    params: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: int = 3600
    max_retries: int = 3
    retry_delay_seconds: int = 30
    environment: dict[str, str] = Field(default_factory=dict)
    resource_limits: dict[str, Any] = Field(default_factory=dict)

    def get_param(self, key: str, default: Any = None) -> Any:
        """Get parameter value.

        Args:
            key: Parameter key.
            default: Default value.

        Returns:
            Parameter value.
        """
        return self.params.get(key, default)

    def set_param(self, key: str, value: Any) -> None:
        """Set parameter value.

        Args:
            key: Parameter key.
            value: Parameter value.
        """
        self.params[key] = value


class ScannerContext(BaseModel):
    """Scanner execution context."""

    execution_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    assessment_id: str | None = None
    scanner_id: str
    targets: list[ScannerTarget] = Field(default_factory=list)
    config: ScannerConfig
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    started_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    environment: dict[str, str] = Field(default_factory=dict)
    parent_execution_id: str | None = None
    correlation_id: str | None = None

    @property
    def target_count(self) -> int:
        """Get target count."""
        return len(self.targets)

    @property
    def total_hosts(self) -> int:
        """Estimate total hosts."""
        return sum(t.host_count for t in self.targets)

    def get_target_by_id(self, target_id: str) -> ScannerTarget | None:
        """Get target by ID.

        Args:
            target_id: Target ID.

        Returns:
            Target or None.
        """
        for target in self.targets:
            if target.id == target_id:
                return target
        return None

    def get_targets_by_type(self, target_type: str) -> list[ScannerTarget]:
        """Get targets by type.

        Args:
            target_type: Target type.

        Returns:
            List of targets.
        """
        return [t for t in self.targets if t.target_type == target_type]

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "execution_id": self.execution_id,
            "assessment_id": self.assessment_id,
            "scanner_id": self.scanner_id,
            "targets": [t.model_dump() for t in self.targets],
            "config": self.config.model_dump(),
            "created_at": self.created_at.isoformat(),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "metadata": self.metadata,
            "environment": self.environment,
            "parent_execution_id": self.parent_execution_id,
            "correlation_id": self.correlation_id,
        }
