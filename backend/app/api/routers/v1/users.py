"""Users Router for Sentinel SIEM.

User management endpoints.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request, Depends

from app.api.pagination import OffsetPaginationParams
from app.api.filters import UserFilter
from app.api.sorting import UserSort
from app.api.responses import APIResponse, create_success_response
from app.api.dependencies import require_authentication

router = APIRouter(prefix="/users")


@router.get(
    "",
    response_model=APIResponse[dict[str, Any]],
    summary="List Users",
    description="Get a list of all users",
    operation_id="list_users",
)
async def list_users(
    request: Request,
    pagination: OffsetPaginationParams = Depends(),
    filters: UserFilter = Depends(),
    sort: UserSort = Depends(),
    user: dict[str, Any] = Depends(require_authentication),
) -> APIResponse:
    """List users with filtering, sorting, and pagination.

    Args:
        request: FastAPI request.
        pagination: Pagination parameters.
        filters: User filters.
        sort: Sorting parameters.
        user: Current authenticated user.

    Returns:
        List of users.
    """
    # TODO: Implement with application layer
    return create_success_response(
        data={
            "items": [],
            "pagination": {
                "total_count": 0,
                "page": pagination.page,
                "page_size": pagination.page_size,
                "page_count": 0,
                "has_next": False,
                "has_prev": False,
            },
        }
    )


@router.get(
    "/{user_id}",
    response_model=APIResponse[dict[str, Any]],
    summary="Get User",
    description="Get user by ID",
    operation_id="get_user",
)
async def get_user(
    request: Request,
    user_id: str,
    user: dict[str, Any] = Depends(require_authentication),
) -> APIResponse:
    """Get user by ID.

    Args:
        request: FastAPI request.
        user_id: User ID.
        user: Current authenticated user.

    Returns:
        User details.
    """
    # TODO: Implement with application layer
    return create_success_response(data={})


@router.post(
    "",
    response_model=APIResponse[dict[str, Any]],
    status_code=201,
    summary="Create User",
    description="Create a new user",
    operation_id="create_user",
)
async def create_user(
    request: Request,
    data: dict[str, Any],
    user: dict[str, Any] = Depends(require_authentication),
) -> APIResponse:
    """Create a new user.

    Args:
        request: FastAPI request.
        data: User data.
        user: Current authenticated user.

    Returns:
        Created user.
    """
    # TODO: Implement with application layer
    return create_success_response(data={})


@router.put(
    "/{user_id}",
    response_model=APIResponse[dict[str, Any]],
    summary="Update User",
    description="Update an existing user",
    operation_id="update_user",
)
async def update_user(
    request: Request,
    user_id: str,
    data: dict[str, Any],
    user: dict[str, Any] = Depends(require_authentication),
) -> APIResponse:
    """Update an existing user.

    Args:
        request: FastAPI request.
        user_id: User ID.
        data: User data.
        user: Current authenticated user.

    Returns:
        Updated user.
    """
    # TODO: Implement with application layer
    return create_success_response(data={})


@router.delete(
    "/{user_id}",
    status_code=204,
    summary="Delete User",
    description="Delete a user",
    operation_id="delete_user",
)
async def delete_user(
    request: Request,
    user_id: str,
    user: dict[str, Any] = Depends(require_authentication),
) -> None:
    """Delete a user.

    Args:
        request: FastAPI request.
        user_id: User ID.
        user: Current authenticated user.
    """
    # TODO: Implement with application layer
    pass


@router.get(
    "/me",
    response_model=APIResponse[dict[str, Any]],
    summary="Get Current User",
    description="Get current authenticated user",
    operation_id="get_current_user",
)
async def get_current_user_info(
    request: Request,
    user: dict[str, Any] = Depends(require_authentication),
) -> APIResponse:
    """Get current authenticated user.

    Args:
        request: FastAPI request.
        user: Current authenticated user.

    Returns:
        Current user details.
    """
    # TODO: Implement with application layer
    return create_success_response(data=user)


@router.put(
    "/me",
    response_model=APIResponse[dict[str, Any]],
    summary="Update Current User",
    description="Update current authenticated user",
    operation_id="update_current_user",
)
async def update_current_user(
    request: Request,
    data: dict[str, Any],
    user: dict[str, Any] = Depends(require_authentication),
) -> APIResponse:
    """Update current authenticated user.

    Args:
        request: FastAPI request.
        data: User data.
        user: Current authenticated user.

    Returns:
        Updated user.
    """
    # TODO: Implement with application layer
    return create_success_response(data={})
