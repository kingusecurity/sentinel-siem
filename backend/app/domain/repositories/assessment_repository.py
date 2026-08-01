"""AssessmentRepository port for Sentinel SIEM.

Repository interface for assessment persistence.
No infrastructure dependencies - this is a port only.

Example:
    class SqlAlchemyAssessmentRepository(AssessmentRepository):
        async def save(self, assessment: Assessment) -> None:
            # SQLAlchemy implementation
            pass
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import AsyncIterator

from app.domain.entities.assessment import Assessment, AssessmentId


class AssessmentRepository(ABC):
    """Repository interface for assessments.

    This is a port - the infrastructure layer provides
    the actual implementation.

    Example:
        repository = PostgresAssessmentRepository(session)
        assessment = await repository.find_by_id(assessment_id)
    """

    @abstractmethod
    async def find_by_id(self, assessment_id: AssessmentId) -> Assessment | None:
        """Find an assessment by ID.

        Args:
            assessment_id: The assessment ID.

        Returns:
            The assessment if found, None otherwise.
        """
        ...

    @abstractmethod
    async def save(self, assessment: Assessment) -> None:
        """Save an assessment.

        Args:
            assessment: The assessment to save.
        """
        ...

    @abstractmethod
    async def delete(self, assessment_id: AssessmentId) -> None:
        """Delete an assessment.

        Args:
            assessment_id: The assessment ID to delete.
        """
        ...

    @abstractmethod
    async def find_all(self) -> AsyncIterator[Assessment]:
        """Find all assessments.

        Returns:
            Iterator of all assessments.
        """
        ...

    @abstractmethod
    async def find_by_status(self, status: str) -> AsyncIterator[Assessment]:
        """Find assessments by status.

        Args:
            status: The assessment status.

        Returns:
            Iterator of assessments with the given status.
        """
        ...

    @abstractmethod
    async def count(self) -> int:
        """Count total assessments.

        Returns:
            The total number of assessments.
        """
        ...

    @abstractmethod
    async def exists_by_id(self, assessment_id: AssessmentId) -> bool:
        """Check if an assessment exists.

        Args:
            assessment_id: The assessment ID.

        Returns:
            True if the assessment exists.
        """
        ...
