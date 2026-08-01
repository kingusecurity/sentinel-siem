"""Report Mapper for Sentinel SIEM.

Maps between Report ORM model and domain entity.
No business rules - pure mapping logic.
"""

from __future__ import annotations

import uuid
from typing import Any

from app.infrastructure.models.report import ReportModel
from app.domain.entities.report import Report, ReportId
from app.domain.value_objects.report_type import ReportType
from app.domain.common.identifier import Identifier


class ReportMapper:
    """Mapper for Report model and domain entity."""

    @staticmethod
    def to_domain(model: ReportModel) -> Report:
        """Convert ORM model to domain entity.

        Args:
            model: The ORM model.

        Returns:
            Domain entity.
        """
        # Map report type string to ReportType
        report_type_map = {
            "COMPLIANCE": ReportType.compliance(),
            "EXECUTIVE": ReportType.executive(),
            "TECHNICAL": ReportType.technical(),
            "INCIDENT": ReportType.incident(),
            "SUMMARY": ReportType.summary(),
        }
        report_type = report_type_map.get(model.report_type, ReportType.summary())

        assessment_id = Identifier.from_value(str(model.assessment_id)) if model.assessment_id else None

        report = Report(
            id=ReportId(str(model.id)),
            title=model.title,
            report_type=report_type,
            assessment_id=assessment_id,
            content=model.content_json or {},
            status=model.status,
            is_approved=model.is_approved,
            generated_at=model.generated_at,
            distributed_at=model.distributed_at,
            created_at=model.created_at,
            updated_at=model.updated_at,
        )

        report._version = model.version
        return report

    @staticmethod
    def to_model(entity: Report) -> ReportModel:
        """Convert domain entity to ORM model.

        Args:
            entity: The domain entity.

        Returns:
            ORM model.
        """
        return ReportModel(
            id=uuid.UUID(str(entity.id)),
            title=entity.title,
            report_type=entity.report_type.value,
            status=entity.status,
            is_approved=entity.is_approved,
            content_json=entity.content if entity.content else None,
            assessment_id=uuid.UUID(str(entity.assessment_id)) if entity.assessment_id else None,
            generated_at=entity.generated_at,
            distributed_at=entity.distributed_at,
            approved_at=entity.approved_at,
            created_at=entity.created_at,
            updated_at=entity.updated_at,
            version=entity.version,
        )

    @staticmethod
    def update_model(model: ReportModel, entity: Report) -> ReportModel:
        """Update ORM model from domain entity.

        Args:
            model: The existing ORM model.
            entity: The domain entity with updates.

        Returns:
            Updated ORM model.
        """
        model.title = entity.title
        model.report_type = entity.report_type.value
        model.status = entity.status
        model.is_approved = entity.is_approved
        model.content_json = entity.content if entity.content else None
        model.generated_at = entity.generated_at
        model.distributed_at = entity.distributed_at
        model.approved_at = entity.approved_at
        model.updated_at = entity.updated_at
        model.version = entity.version
        return model
