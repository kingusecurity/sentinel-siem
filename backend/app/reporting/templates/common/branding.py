"""Branding Template for Sentinel SIEM Reporting Engine.

Branding template.
"""

from __future__ import annotations

from typing import Any

from app.reporting.models.template import BrandingConfig


class BrandingTemplate:
    """Branding template.

    Generates branding elements.

    Example:
        template = BrandingTemplate()
        content = template.render_header(branding)
    """

    def render_header(self, branding: BrandingConfig) -> str:
        """Render header branding.

        Args:
            branding: Branding configuration.

        Returns:
            Rendered content.
        """
        parts = []

        if branding.logo_path:
            parts.append(f"![Logo]({branding.logo_path})")

        if branding.company_name:
            parts.append(f"**{branding.company_name}**")

        return " ".join(parts) if parts else ""

    def get_colors(self, branding: BrandingConfig) -> dict[str, str]:
        """Get color scheme.

        Args:
            branding: Branding configuration.

        Returns:
            Color scheme.
        """
        default_colors = {
            "primary": "#1a1a2e",
            "secondary": "#16213e",
            "accent": "#0f3460",
            "critical": "#e74c3c",
            "high": "#e67e22",
            "medium": "#f1c40f",
            "low": "#3498db",
            "informational": "#95a5a6",
        }

        return {**default_colors, **branding.colors}

    def get_fonts(self, branding: BrandingConfig) -> dict[str, str]:
        """Get font configuration.

        Args:
            branding: Branding configuration.

        Returns:
            Font configuration.
        """
        default_fonts = {
            "title": "Helvetica-Bold",
            "heading": "Helvetica-Bold",
            "body": "Helvetica",
            "code": "Courier",
        }

        return {**default_fonts, **branding.fonts}
