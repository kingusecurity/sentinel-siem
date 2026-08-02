"""Template Model for Sentinel SIEM Reporting Engine.

Report template definitions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ReportTemplate:
    """Immutable report template.

    Defines report template configuration.

    Attributes:
        template_id: Template identifier.
        name: Template name.
        description: Template description.
        report_type: Report type.
        sections: Section definitions.
        branding: Branding configuration.
        metadata: Template metadata.
    """

    template_id: str = ""
    name: str = ""
    description: str = ""
    report_type: str = ""
    sections: list[SectionDefinition] = field(default_factory=list)
    branding: BrandingConfig = field(default_factory=BrandingConfig)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "template_id": self.template_id,
            "name": self.name,
            "description": self.description,
            "report_type": self.report_type,
            "sections": [s.to_dict() for s in self.sections],
            "branding": self.branding.to_dict(),
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReportTemplate:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            ReportTemplate instance.
        """
        return cls(
            template_id=data.get("template_id", ""),
            name=data.get("name", ""),
            description=data.get("description", ""),
            report_type=data.get("report_type", ""),
            sections=[SectionDefinition.from_dict(s) for s in data.get("sections", [])],
            branding=BrandingConfig.from_dict(data.get("branding", {})),
            metadata=data.get("metadata", {}),
        )


@dataclass(frozen=True)
class SectionDefinition:
    """Immutable section definition.

    Defines a report section.

    Attributes:
        section_id: Section identifier.
        name: Section name.
        section_type: Section type.
        order: Section order.
        required: Whether section is required.
        template: Section template.
        conditions: Rendering conditions.
    """

    section_id: str = ""
    name: str = ""
    section_type: str = ""
    order: int = 0
    required: bool = True
    template: str = ""
    conditions: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "section_id": self.section_id,
            "name": self.name,
            "section_type": self.section_type,
            "order": self.order,
            "required": self.required,
            "template": self.template,
            "conditions": self.conditions,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SectionDefinition:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            SectionDefinition instance.
        """
        return cls(
            section_id=data.get("section_id", ""),
            name=data.get("name", ""),
            section_type=data.get("section_type", ""),
            order=data.get("order", 0),
            required=data.get("required", True),
            template=data.get("template", ""),
            conditions=data.get("conditions", {}),
        )


@dataclass(frozen=True)
class BrandingConfig:
    """Immutable branding configuration.

    Defines report branding.

    Attributes:
        logo_path: Logo file path.
        company_name: Company name.
        colors: Color scheme.
        fonts: Font configuration.
        footer_text: Footer text.
        watermark: Watermark text.
    """

    logo_path: str = ""
    company_name: str = ""
    colors: dict[str, str] = field(default_factory=dict)
    fonts: dict[str, str] = field(default_factory=dict)
    footer_text: str = ""
    watermark: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "logo_path": self.logo_path,
            "company_name": self.company_name,
            "colors": self.colors,
            "fonts": self.fonts,
            "footer_text": self.footer_text,
            "watermark": self.watermark,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BrandingConfig:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            BrandingConfig instance.
        """
        return cls(
            logo_path=data.get("logo_path", ""),
            company_name=data.get("company_name", ""),
            colors=data.get("colors", {}),
            fonts=data.get("fonts", {}),
            footer_text=data.get("footer_text", ""),
            watermark=data.get("watermark", ""),
        )
