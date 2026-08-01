"""ActiveAsset Specification for Sentinel SIEM.

Specification for identifying active assets.
No infrastructure dependencies.

Example:
    spec = ActiveAssetSpec()
    if spec.is_satisfied_by(asset):
        print("Asset is active")
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.domain.common.specification import Specification


class ActiveAssetSpec(Specification[Any]):
    """Specification for active assets.

    An asset is considered active if it has been recently
    seen or is currently monitored.

    Business Rules:
    - Asset must have recent activity
    - Asset must not be decommissioned
    """

    def __init__(self, lookback_days: int = 30) -> None:
        """Initialize the specification.

        Args:
            lookback_days: Number of days to look back for activity.
        """
        self._lookback_days = lookback_days

    def is_satisfied_by(self, candidate: Any) -> bool:
        """Check if the asset is active."""
        # Check if asset is marked as inactive
        if hasattr(candidate, 'is_active') and not candidate.is_active:
            return False

        # Check for recent activity
        if hasattr(candidate, 'last_seen_at') and candidate.last_seen_at:
            cutoff = datetime.now(timezone.utc).replace(
                hour=0, minute=0, second=0, microsecond=0
            )
            from datetime import timedelta
            cutoff -= timedelta(days=self._lookback_days)
            return candidate.last_seen_at >= cutoff

        # Check if asset has been updated recently
        if hasattr(candidate, 'updated_at') and candidate.updated_at:
            from datetime import timedelta
            cutoff = datetime.now(timezone.utc) - timedelta(days=self._lookback_days)
            return candidate.updated_at >= cutoff

        # If no timestamp info, consider active by default
        return True
