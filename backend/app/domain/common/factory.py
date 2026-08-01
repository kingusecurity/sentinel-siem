"""Factory base class for Sentinel SIEM.

Abstract factory for creating complex domain objects.
Ensures objects are created in a valid state.

Example:
    factory = AssessmentFactory()
    assessment = factory.create(name="Q4 Audit")
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Generic, TypeVar

T = TypeVar("T")


class Factory(ABC, Generic[T]):
    """Base class for domain factories.

    Factories encapsulate complex creation logic and ensure
    objects are created in a valid state.

    Example:
        class AssessmentFactory(Factory[Assessment]):
            def create(self, name: str, assets: list[Asset]) -> Assessment:
                return Assessment.create(name=name, assets=assets)
    """

    @abstractmethod
    def create(self, **kwargs: Any) -> T:
        """Create a new domain object.

        Args:
            **kwargs: Parameters for creating the object.

        Returns:
            A new domain object instance.
        """
        ...
