"""Footer Template for Sentinel SIEM Reporting Engine.

Footer template.
"""

from __future__ import annotations

from typing import Any

from app.reporting.models.template import BrandingConfig


class FooterTemplate:
    """Footer template.

    Generates footer content.

    Example:
        template = FooterTemplate()
        content = template.render(page_number, branding)
    """

    def render(
        self,
        page_number: int,
        branding: BrandingConfig,
    ) -> str:
        """Render footer.

        Args:
            page_number: Page number.
            branding: Branding configuration.

        Returns:
            Rendered content.
        """
        parts = []

        # Add company name
        if branding.company_name:
            parts.append(branding.company_name)

        # Add footer text
        if branding.footer_text:
            parts.append(branding.footer_text)

        # Add page number
        parts.append(f"Page {page_number}")

        return " | ".join(parts)
