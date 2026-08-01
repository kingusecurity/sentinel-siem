"""Finding Mapper for Sentinel SIEM.

Maps between Finding ORM model and domain entity.
No business rules - pure mapping logic.
"""

from __future__ import annotations

import uuid
from typing import Any

from app.infrastructure.models.finding import FindingModel
from app.domain.entities.finding import Finding, FindingId
from app.domain.value_objects.severity import Severity
from app.domain.value_objects.risk_score import RiskScore
from app.domain.value_objects.finding_status import FindingStatus
from app.domain.common.identifier import Identifier


class FindingMapper:
    """Mapper for Finding model and domain entity."""

    @staticmethod
    def to_domain(model: FindingModel) -> Finding:
        """Convert ORM model to domain entity.

        Args:
            model: The ORM model.

        Returns:
            Domain entity.
        """
        severity = Severity(model.severity)
        risk_score = RiskScore(model.risk_score)

        # Map status string to FindingStatus
        status_map = {
            "OPEN": FindingStatus.open(),
            "IN_PROGRESS": FindingStatus.in_progress(),
            "RESOLVED": FindingStatus.resolved(),
            "FALSE_POSITIVE": FindingStatus.false_positive(),
            "ACCEPTED": FindingStatus.accepted(),
        }
        status = status_map.get(model.status, FindingStatus.open())

        asset_id = Identifier.from_value(str(model.asset_id)) if model.asset_id else None
        assessment_id = Identifier.from_value(str(model.assessment_id)) if model.assessment_id else None

        finding = Finding(
            id=FindingId(str(model.id)),
            title=model.title,
            description=model.description or "",
            severity=severity,
            risk_score=risk_score,
            status=status,
            asset_id=asset_id,
            assessment_id=assessment_id,
            recommendation=model.recommendation or "",
            references=model.references_json or [],
            discovered_at=model.discovered_at,
            resolved_at=model.resolved_at,
            created_at=model.created_at,
            updated_at=model.updated_at,
        )

        finding._version = model.version
        return finding

    @staticmethod
    def to_model(entity: Finding) -> FindingModel:
        """Convert domain entity to ORM model.

        Args:
            entity: The domain entity.

        Returns:
            ORM model.
        """
        return FindingModel(
            id=uuid.UUID(str(entity.id)),
            title=entity.title,
            description=entity.description,
            severity=entity.severity.value,
            risk_score=entity.risk_score.value,
            status=entity.status.value,
            recommendation=entity.recommendation,
            references_json=entity.references if entity.references else None,
            asset_id=uuid.UUID(str(entity.asset_id)) if entity.asset_id else None,
            assessment_id=uuid.UUID(str(entity.assessment_id)) if entity.assessment_id else None,
            discovered_at=entity.discovered_at,
            resolved_at=entity.resolved_at,
            created_at=entity.created_at,
            updated_at=entity.updated_at,
            version=entity.version,
        )

    @staticmethod
    def update_model(model: FindingModel, entity: Finding) -> FindingModel:
        """Update ORM model from domain entity.

        Args:
            model: The existing ORM model.
            entity: The domain entity with updates.

        Returns:
            Updated ORM model.
        """
        model.title = entity.title
        model.description = entity.description
        model.severity = entity.severity.value
        model.risk_score = entity.risk_score.value
        model.status = entity.status.value
        model.recommendation = entity.recommendation
        model.references_json = entity.references if entity.references else None
        model.resolved_at = entity.resolved_at
        model.updated_at = entity.updated_at
        model.version = entity.version
        return model
