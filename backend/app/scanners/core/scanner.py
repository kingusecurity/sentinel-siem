"""Scanner Model for Sentinel SIEM.

Base scanner interface and definitions.
"""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ScannerStatus(str, Enum):
    """Scanner status."""

    UNAVAILABLE = "unavailable"
    INITIALIZING = "initializing"
    READY = "ready"
    RUNNING = "running"
    ERROR = "error"
    DISABLED = "disabled"


class ScannerCapability(BaseModel):
    """Scanner capability definition."""

    name: str
    description: str = ""
    supported_target_types: list[str] = Field(default_factory=list)
    required_config: list[str] = Field(default_factory=list)
    optional_config: list[str] = Field(default_factory=list)
    max_concurrent: int = 10
    timeout_seconds: int = 3600


class ScannerMetadata(BaseModel):
    """Scanner metadata."""

    scanner_id: str
    name: str
    version: str
    author: str = ""
    description: str = ""
    capabilities: list[ScannerCapability] = Field(default_factory=list)
    supported_target_types: list[str] = Field(default_factory=list)
    required_config: list[str] = Field(default_factory=list)
    optional_config: list[str] = Field(default_factory=list)
    default_timeout: int = 3600
    max_concurrent: int = 10
    tags: list[str] = Field(default_factory=list)
    min_platform_version: str = "0.5.0"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ScannerHealth(BaseModel):
    """Scanner health status."""

    status: ScannerStatus = ScannerStatus.UNAVAILABLE
    last_check: datetime | None = None
    last_error: str | None = None
    uptime_seconds: int = 0
    total_executions: int = 0
    successful_executions: int = 0
    failed_executions: int = 0
    average_duration_ms: float = 0.0
    memory_usage_mb: float = 0.0
    cpu_usage_percent: float = 0.0

    @property
    def success_rate(self) -> float:
        """Calculate success rate."""
        if self.total_executions == 0:
            return 0.0
        return (self.successful_executions / self.total_executions) * 100


class BaseScanner(ABC):
    """Base scanner interface.

    All scanners must implement this interface.

    Example:
        class NmapScanner(BaseScanner):
            @property
            def metadata(self) -> ScannerMetadata:
                return ScannerMetadata(
                    scanner_id="nmap",
                    name="Nmap Scanner",
                    version="1.0.0",
                )

            async def execute(self, context: ScannerContext) -> ScannerResult:
                # Implementation
                pass
    """

    @property
    @abstractmethod
    def metadata(self) -> ScannerMetadata:
        """Get scanner metadata."""
        ...

    @property
    def scanner_id(self) -> str:
        """Get scanner ID."""
        return self.metadata.scanner_id

    @property
    def name(self) -> str:
        """Get scanner name."""
        return self.metadata.name

    @property
    def version(self) -> str:
        """Get scanner version."""
        return self.metadata.version

    @abstractmethod
    async def initialize(self, config: dict[str, Any]) -> None:
        """Initialize scanner.

        Args:
            config: Scanner configuration.
        """
        ...

    @abstractmethod
    async def execute(self, context: Any) -> Any:
        """Execute scanner.

        Args:
            context: Execution context.

        Returns:
            Scanner result.
        """
        ...

    @abstractmethod
    async def cleanup(self) -> None:
        """Cleanup scanner resources."""
        ...

    @abstractmethod
    async def health_check(self) -> ScannerHealth:
        """Check scanner health.

        Returns:
            Health status.
        """
        ...

    async def validate_config(self, config: dict[str, Any]) -> bool:
        """Validate scanner configuration.

        Args:
            config: Configuration to validate.

        Returns:
            True if valid.
        """
        required = self.metadata.required_config
        for key in required:
            if key not in config:
                return False
        return True

    def supports_target_type(self, target_type: str) -> bool:
        """Check if scanner supports target type.

        Args:
            target_type: Target type.

        Returns:
            True if supported.
        """
        return target_type in self.metadata.supported_target_types

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "scanner_id": self.scanner_id,
            "name": self.name,
            "version": self.version,
            "status": ScannerStatus.READY.value,
            "capabilities": [c.model_dump() for c in self.metadata.capabilities],
            "supported_target_types": self.metadata.supported_target_types,
            "required_config": self.metadata.required_config,
            "optional_config": self.metadata.optional_config,
            "default_timeout": self.metadata.default_timeout,
            "max_concurrent": self.metadata.max_concurrent,
            "tags": self.metadata.tags,
        }
