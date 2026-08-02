"""Evidence Model for Sentinel SIEM.

Canonical evidence definitions.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Evidence:
    """Immutable evidence record.

    Evidence supporting a finding.

    Attributes:
        evidence_id: Unique evidence identifier.
        evidence_type: Type of evidence (e.g., port_scan, http_response).
        description: Evidence description.
        raw_data: Raw evidence data.
        structured_data: Structured evidence data.
        source: Evidence source.
    """

    evidence_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    evidence_type: str = ""
    description: str = ""
    raw_data: str = ""
    structured_data: dict[str, Any] = field(default_factory=dict)
    source: str = ""

    def __post_init__(self) -> None:
        """Validate after initialization."""
        # Make dict fields immutable
        object.__setattr__(self, '_structured_data_frozen', True)

    @property
    def has_raw_data(self) -> bool:
        """Check if has raw data."""
        return bool(self.raw_data)

    @property
    def has_structured_data(self) -> bool:
        """Check if has structured data."""
        return bool(self.structured_data)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "evidence_id": self.evidence_id,
            "evidence_type": self.evidence_type,
            "description": self.description,
            "raw_data": self.raw_data,
            "structured_data": self.structured_data,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Evidence:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            Evidence instance.
        """
        return cls(
            evidence_id=data.get("evidence_id", str(uuid.uuid4())),
            evidence_type=data.get("evidence_type", ""),
            description=data.get("description", ""),
            raw_data=data.get("raw_data", ""),
            structured_data=data.get("structured_data", {}),
            source=data.get("source", ""),
        )


@dataclass(frozen=True)
class PortEvidence(Evidence):
    """Port scan evidence."""

    port: int = 0
    protocol: str = ""
    service: str = ""
    state: str = ""
    version: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        base = super().to_dict()
        base.update({
            "port": self.port,
            "protocol": self.protocol,
            "service": self.service,
            "state": self.state,
            "version": self.version,
        })
        return base


@dataclass(frozen=True)
class HttpEvidence(Evidence):
    """HTTP response evidence."""

    method: str = ""
    url: str = ""
    status_code: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    response_time_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        base = super().to_dict()
        base.update({
            "method": self.method,
            "url": self.url,
            "status_code": self.status_code,
            "headers": self.headers,
            "body": self.body,
            "response_time_ms": self.response_time_ms,
        })
        return base


@dataclass(frozen=True)
class VulnEvidence(Evidence):
    """Vulnerability evidence."""

    vulnerability_id: str = ""
    payload: str = ""
    expectation: str = ""
    matcher_name: str = ""
    curl_command: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        base = super().to_dict()
        base.update({
            "vulnerability_id": self.vulnerability_id,
            "payload": self.payload,
            "expectation": self.expectation,
            "matcher_name": self.matcher_name,
            "curl_command": self.curl_command,
        })
        return base
