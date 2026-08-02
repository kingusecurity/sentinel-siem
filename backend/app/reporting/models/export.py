"""Export Model for Sentinel SIEM Reporting Engine.

Export format definitions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ExportFormat(Enum):
    """Export format enumeration."""

    PDF = "pdf"
    HTML = "html"
    JSON = "json"
    CSV = "csv"
    MARKDOWN = "markdown"
    DOCX = "docx"
    XLSX = "xlsx"


@dataclass(frozen=True)
class ExportConfig:
    """Immutable export configuration.

    Defines export settings.

    Attributes:
        format: Export format.
        output_path: Output file path.
        options: Format-specific options.
        metadata: Export metadata.
    """

    format: ExportFormat = ExportFormat.PDF
    output_path: str = ""
    options: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "format": self.format.value,
            "output_path": self.output_path,
            "options": self.options,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExportConfig:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            ExportConfig instance.
        """
        return cls(
            format=ExportFormat(data.get("format", "pdf")),
            output_path=data.get("output_path", ""),
            options=data.get("options", {}),
            metadata=data.get("metadata", {}),
        )


@dataclass(frozen=True)
class ExportResult:
    """Immutable export result.

    Contains export output information.

    Attributes:
        success: Whether export succeeded.
        format: Export format.
        file_path: Output file path.
        file_size: File size in bytes.
        page_count: Page count (for PDF).
        metadata: Result metadata.
    """

    success: bool = False
    format: ExportFormat = ExportFormat.PDF
    file_path: str = ""
    file_size: int = 0
    page_count: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "success": self.success,
            "format": self.format.value,
            "file_path": self.file_path,
            "file_size": self.file_size,
            "page_count": self.page_count,
            "metadata": self.metadata,
        }
