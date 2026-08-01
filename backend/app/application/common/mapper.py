"""DTO Mapper abstraction for Sentinel SIEM.

Interfaces for mapping between Domain entities and DTOs.
No infrastructure dependencies.

Example:
    class AssessmentMapper(Mapper[Assessment, AssessmentDTO]):
        def to_dto(self, entity: Assessment) -> AssessmentDTO:
            return AssessmentDTO(id=str(entity.id), name=entity.name)
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Generic, TypeVar

from app.application.common.dto import DTO

E = TypeVar("E")
D = TypeVar("D", bound=DTO)


class Mapper(ABC, Generic[E, D]):
    """Base mapper interface for Domain-to-DTO conversion.

    Type Parameters:
        E: The domain entity type.
        D: The DTO type.
    """

    @abstractmethod
    def to_dto(self, entity: E) -> D:
        """Convert domain entity to DTO.

        Args:
            entity: The domain entity.

        Returns:
            The DTO representation.
        """
        ...

    @abstractmethod
    def to_entity(self, dto: D) -> E:
        """Convert DTO to domain entity.

        Args:
            dto: The DTO.

        Returns:
            The domain entity.
        """
        ...

    def to_dto_list(self, entities: list[E]) -> list[D]:
        """Convert a list of entities to DTOs.

        Args:
            entities: List of domain entities.

        Returns:
            List of DTOs.
        """
        return [self.to_dto(entity) for entity in entities]

    def to_entity_list(self, dtos: list[D]) -> list[E]:
        """Convert a list of DTOs to entities.

        Args:
            dtos: List of DTOs.

        Returns:
            List of domain entities.
        """
        return [self.to_entity(dto) for dto in dtos]


class CommandMapper(ABC, Generic[E, C]):
    """Mapper for converting commands to domain entities.

    Type Parameters:
        E: The domain entity type.
        C: The command type.
    """

    @abstractmethod
    def to_entity(self, command: C) -> E:
        """Convert command to domain entity.

        Args:
            command: The command.

        Returns:
            The domain entity.
        """
        ...


class QueryMapper(ABC, Generic[E, Q]):
    """Mapper for converting domain entities to query results.

    Type Parameters:
        E: The domain entity type.
        Q: The query result type.
    """

    @abstractmethod
    def to_result(self, entity: E) -> Q:
        """Convert domain entity to query result.

        Args:
            entity: The domain entity.

        Returns:
            The query result.
        """
        ...
