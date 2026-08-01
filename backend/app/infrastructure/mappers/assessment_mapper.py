"""Assessment Mapper for Sentinel SIEM.

Maps between Assessment ORM model and domain entity.
No business rules - pure mapping logic.
"""

from __future__ import annotations

import uuid
from typing import Any

from app.infrastructure.models.assessment import AssessmentModel
from app.domain.entities.assessment import Assessment, AssessmentId
from app.domain.entities.asset import AssetId


class AssessmentMapper:
    """Mapper for Assessment model and domain entity."""

    @staticmethod
    def to_domain(model: AssessmentModel) -> Assessment:
        """Convert ORM model to domain entity.

        Args:
            model: The ORM model.

        Returns:
            Domain entity.
        """
        assessment = Assessment(
            id=AssessmentId(str(model.id)),
            name=model.name,
            description=model.description or "",
            status=model.status,
            created_at=model.created_at,
            updated_at=model.updated_at,
        )

        # Set version for optimistic locking
        assessment._version = model.version

        # Map findings
        if model.findings:
            from app.infrastructure.mappers.finding_mapper import FindingMapper
            assessment.findings = [FindingMapper.to_domain(f) for f in model.findings]

        # Map assets (from association table)
        if hasattr(model, 'assets') and model.assets:
            assessment.assets = [AssetId(str(a.id)) for a in model.assets]

        return assessment

    @staticmethod
    def to_model(entity: Assessment) -> AssessmentModel:
        """Convert domain entity to ORM model.

        Args:
            entity: The domain entity.

        Returns:
            ORM model.
        """
        return AssessmentModel(
            id=uuid.UUID(str(entity.id)),
            name=entity.name,
            description=entity.description,
            status=entity.status,
            started_at=entity.started_at,
            completed_at=entity.completed_at,
            created_at=entity.created_at,
            updated_at=entity.updated_at,
            version=entity.version,
        )

    @staticmethod
    def update_model(model: AssessmentModel, entity: Assessment) -> AssessmentModel:
        """Update ORM model from domain entity.

        Args:
            model: The existing ORM model.
            entity: The domain entity with updates.

        Returns:
            Updated ORM model.
        """
        model.name = entity.name
        model.description = entity.description
        model.status = entity.status
        model.started_at = entity.started_at
        model.completed_at = entity.completed_at
        model.updated_at = entity.updated_at
        model.version = entity.version
        return model
