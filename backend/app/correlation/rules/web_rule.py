"""Web Rule for Sentinel SIEM Correlation Engine.

Web-based correlation rule.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.rules.base import BaseCorrelationRule
from app.correlation.models.correlation_rule import RuleMatch


class WebRule(BaseCorrelationRule):
    """Web correlation rule.

    Correlates findings affecting same URL/path.

    Example:
        rule = WebRule()
        match = rule.match(finding_a, finding_b)
    """

    def __init__(self, **kwargs: Any) -> None:
        """Initialize rule.

        Args:
            **kwargs: Additional arguments.
        """
        super().__init__(
            rule_id="web_match",
            rule_name="Web Match",
            description="Correlate findings affecting same URL or path",
            priority=65,
            weight=0.75,
            **kwargs,
        )

    @property
    def rule_type(self) -> str:
        """Get rule type."""
        return "web"

    def match(
        self,
        finding_a: CanonicalFinding,
        finding_b: CanonicalFinding,
    ) -> RuleMatch:
        """Check if findings affect same web resource.

        Args:
            finding_a: First finding.
            finding_b: Second finding.

        Returns:
            Rule match result.
        """
        url_a = finding_a.url
        url_b = finding_b.url

        if not url_a or not url_b:
            return self._create_match(finding_a, finding_b, 0.0)

        # Parse URLs
        parsed_a = urlparse(url_a)
        parsed_b = urlparse(url_b)

        # Check host match
        host_match = parsed_a.hostname == parsed_b.hostname

        # Check path match
        path_match = parsed_a.path == parsed_b.path

        # Calculate score
        if host_match and path_match:
            score = 1.0
        elif host_match:
            # Same host, different path
            path_similarity = self._path_similarity(parsed_a.path, parsed_b.path)
            score = 0.5 + (path_similarity * 0.3)
        else:
            score = 0.0

        return self._create_match(
            finding_a,
            finding_b,
            score,
            {
                "host_match": host_match,
                "path_match": path_match,
                "url_a": url_a,
                "url_b": url_b,
            },
        )

    def get_group_key(self, finding: CanonicalFinding) -> str | None:
        """Get group key for finding.

        Args:
            finding: Finding.

        Returns:
            Group key or None.
        """
        if not finding.url:
            return None

        parsed = urlparse(finding.url)
        host = parsed.hostname or ""
        path = parsed.path.rstrip('/')

        if path:
            return f"web:{host}{path}"
        return f"web:{host}"

    def _path_similarity(self, path_a: str, path_b: str) -> float:
        """Calculate path similarity.

        Args:
            path_a: First path.
            path_b: Second path.

        Returns:
            Similarity score.
        """
        if not path_a or not path_b:
            return 0.0

        # Split into segments
        segments_a = [s for s in path_a.split('/') if s]
        segments_b = [s for s in path_b.split('/') if s]

        if not segments_a or not segments_b:
            return 0.0

        # Find common prefix
        common = 0
        for sa, sb in zip(segments_a, segments_b):
            if sa == sb:
                common += 1
            else:
                break

        max_len = max(len(segments_a), len(segments_b))
        return common / max_len if max_len > 0 else 0.0
