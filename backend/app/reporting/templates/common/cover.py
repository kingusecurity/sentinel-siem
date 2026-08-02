"""Cover Template for Sentinel SIEM Reporting Engine.

Cover page template.
"""

from __future__ import annotations

from typing import Any

from app.reporting.models.template import BrandingConfig


class CoverTemplate:
    """Cover page template.

    Generates cover page content.

    Example:
        template = CoverTemplate()
        content = template.render(title, metadata, branding)
    """

    def render(
        self,
        title: str,
        metadata: dict[str, Any],
        branding: BrandingConfig,
    ) -> str:
        """Render cover page.

        Args:
            title: Report title.
            metadata: Report metadata.
            branding: Branding configuration.

        Returns:
            Rendered content.
        """
        parts = []

        # Add logo placeholder
        if branding.logo_path:
            parts.append(f"![Logo]({branding.logo_path})")
            parts.append("")

        # Add company name
        if branding.company_name:
            parts.append(f"**{branding.company_name}**")
            parts.append("")

        # Add title
        parts.append(f"# {title}")
        parts.append("")

        # Add metadata
        if metadata.get("organization"):
            parts.append(f"**Organization:** {metadata['organization']}")
        if metadata.get("date"):
            parts.append(f"**Date:** {metadata['date']}")
        if metadata.get("version"):
            parts.append(f"**Version:** {metadata['version']}")
        if metadata.get("classification"):
            parts.append(f"**Classification:** {metadata['classification']}")

        return "\n".join(parts)
