"""AssessmentFactory for Sentinel SIEM.

Factory for creating Assessment aggregates with complex initialization.
No infrastructure dependencies.

Example:
    factory = AssessmentFactory()
    assessment = factory.create(
        name="Q4 Security Audit",
        assets=[asset1, asset2]
    )
"""

from __future__ import annotations

from typing import Any

from app.domain.common.factory import Factory
from app.domain.entities.assessment import Assessment, AssessmentId
from app.domain.value_objects.hostname import Hostname
from app.domain.value_objects.ip_address import IPAddress
from app.domain.value_objects.asset_type import AssetType


class AssessmentFactory(Factory[Assessment]):
    """Factory for creating Assessment aggregates.

    Handles complex initialization logic and ensures
    assessments are created in a valid state.

    Business Rules:
    - Assessment must have at least one asset
    - Assessment name is required
    - Initial status is DRAFT
    """

    def create(
        self,
        name: str,
        description: str = "",
        assets: list[Any] | None = None,
        **kwargs: Any,
    ) -> Assessment:
        """Create a new assessment.

        Args:
            name: The assessment name.
            description: Optional description.
            assets: Initial assets to include.

        Returns:
            A new Assessment instance.

        Raises:
            BusinessRuleError: If no assets provided.
        """
        if not assets:
            from app.domain.common.exceptions import BusinessRuleError
            raise BusinessRuleError(
                "assessment_create",
                "Assessment must have at least one asset"
            )

        assessment = Assessment.create(name=name, description=description)

        for asset in assets:
            assessment.add_asset(asset)

        return assessment

    def create_draft(
        self,
        name: str,
        description: str = "",
    ) -> Assessment:
        """Create a draft assessment without assets.

        Args:
            name: The assessment name.
            description: Optional description.

        Returns:
            A new Assessment in DRAFT status.
        """
        return Assessment.create(name=name, description=description)
