"""Service Dependencies for Sentinel SIEM.

Provides application service instances.
"""

from __future__ import annotations

from typing import Any

from fastapi import Depends

from app.api.dependencies.container import get_container
from app.api.dependencies.unit_of_work import get_unit_of_work


async def get_assessment_service(
    unit_of_work: Any = Depends(get_unit_of_work),
) -> Any:
    """Get assessment service.

    Args:
        unit_of_work: Unit of work instance.

    Returns:
        Assessment service instance.
    """
    container = get_container()
    # TODO: Get from application layer
    # return AssessmentService(unit_of_work)
    return None


async def get_asset_service(
    unit_of_work: Any = Depends(get_unit_of_work),
) -> Any:
    """Get asset service.

    Args:
        unit_of_work: Unit of work instance.

    Returns:
        Asset service instance.
    """
    container = get_container()
    # TODO: Get from application layer
    return None


async def get_finding_service(
    unit_of_work: Any = Depends(get_unit_of_work),
) -> Any:
    """Get finding service.

    Args:
        unit_of_work: Unit of work instance.

    Returns:
        Finding service instance.
    """
    container = get_container()
    # TODO: Get from application layer
    return None


async def get_report_service(
    unit_of_work: Any = Depends(get_unit_of_work),
) -> Any:
    """Get report service.

    Args:
        unit_of_work: Unit of work instance.

    Returns:
        Report service instance.
    """
    container = get_container()
    # TODO: Get from application layer
    return None


async def get_plugin_service(
    unit_of_work: Any = Depends(get_unit_of_work),
) -> Any:
    """Get plugin service.

    Args:
        unit_of_work: Unit of work instance.

    Returns:
        Plugin service instance.
    """
    container = get_container()
    # TODO: Get from application layer
    return None


async def get_organization_service(
    unit_of_work: Any = Depends(get_unit_of_work),
) -> Any:
    """Get organization service.

    Args:
        unit_of_work: Unit of work instance.

    Returns:
        Organization service instance.
    """
    container = get_container()
    # TODO: Get from application layer
    return None


async def get_user_service(
    unit_of_work: Any = Depends(get_unit_of_work),
) -> Any:
    """Get user service.

    Args:
        unit_of_work: Unit of work instance.

    Returns:
        User service instance.
    """
    container = get_container()
    # TODO: Get from application layer
    return None
