"""Evidence Template for Sentinel SIEM Reporting Engine.

Evidence section template.
"""

from __future__ import annotations

from typing import Any

from app.reporting.models.evidence import EvidenceSection


class EvidenceTemplate:
    """Evidence template.

    Generates evidence section content.

    Example:
        template = EvidenceTemplate()
        content = template.render(evidence_section)
    """

    def render(self, evidence_section: EvidenceSection) -> str:
        """Render evidence section.

        Args:
            evidence_section: Evidence section.

        Returns:
            Rendered content.
        """
        if not evidence_section.entries:
            return "No evidence collected."

        parts = []

        parts.append(f"## {evidence_section.title}")
        parts.append("")

        if evidence_section.summary:
            parts.append(evidence_section.summary)
            parts.append("")

        # Group by type
        by_type: dict[str, list] = {}
        for entry in evidence_section.entries:
            evidence_type = entry.evidence_type
            if evidence_type not in by_type:
                by_type[evidence_type] = []
            by_type[evidence_type].append(entry)

        # Render by type
        for evidence_type, entries in by_type.items():
            parts.append(f"### {evidence_type.title()}")
            parts.append("")

            for entry in entries:
                parts.extend(self._render_entry(entry))
                parts.append("")

        return "\n".join(parts)

    def _render_entry(self, entry: Any) -> list[str]:
        """Render single entry.

        Args:
            entry: Evidence entry.

        Returns:
            Rendered lines.
        """
        lines = []

        lines.append(f"**{entry.title}**")
        lines.append("")

        if entry.description:
            lines.append(entry.description)
            lines.append("")

        if entry.source:
            lines.append(f"**Source:** {entry.source}")

        if entry.timestamp:
            lines.append(f"**Timestamp:** {entry.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")

        if entry.content:
            lines.append("")
            lines.append("```")
            lines.append(entry.content[:500])  # Limit content length
            if len(entry.content) > 500:
                lines.append("... (truncated)")
            lines.append("```")

        return lines
