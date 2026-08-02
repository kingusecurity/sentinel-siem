"""User Schemas for Sentinel SIEM.

Request and response DTOs for users.
"""

from __future__ import annotations

from typing import Any
from datetime import datetime

from pydantic import BaseModel, Field, EmailStr

from app.api.schemas.common.pagination import PaginationMeta


class UserSummary(BaseModel):
    """User summary for lists."""

    id: str = Field(description="User ID")
    email: str = Field(description="Email address")
    full_name: str | None = Field(default=None, description="Full name")
    role: str = Field(description="User role")
    is_active: bool = Field(description="Active status")
    organization_id: str = Field(description="Organization ID")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")

    model_config = {"from_attributes": True}


class UserProfile(BaseModel):
    """User profile response."""

    id: str = Field(description="User ID")
    email: str = Field(description="Email address")
    full_name: str | None = Field(default=None, description="Full name")
    role: str = Field(description="User role")
    is_active: bool = Field(description="Active status")
    organization_id: str = Field(description="Organization ID")
    preferences: dict[str, Any] = Field(default_factory=dict, description="User preferences")
    last_login: datetime | None = Field(default=None, description="Last login timestamp")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")

    model_config = {"from_attributes": True}


class UserResponse(BaseModel):
    """User detail response."""

    id: str = Field(description="User ID")
    email: str = Field(description="Email address")
    full_name: str | None = Field(default=None, description="Full name")
    role: str = Field(description="User role")
    is_active: bool = Field(description="Active status")
    organization_id: str = Field(description="Organization ID")
    preferences: dict[str, Any] = Field(default_factory=dict, description="User preferences")
    last_login: datetime | None = Field(default=None, description="Last login timestamp")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")

    model_config = {"from_attributes": True}


class UserListResponse(BaseModel):
    """User list response."""

    items: list[UserSummary] = Field(description="List of users")
    pagination: PaginationMeta = Field(description="Pagination metadata")


class UserCreateRequest(BaseModel):
    """User create request."""

    email: str = Field(description="Email address", max_length=255)
    full_name: str | None = Field(default=None, description="Full name", max_length=255)
    role: str = Field(description="User role")
    organization_id: str = Field(description="Organization ID")
    password: str = Field(description="Password", min_length=8)

    model_config = {"json_schema_extra": {"example": {
        "email": "user@example.com",
        "full_name": "John Doe",
        "role": "analyst",
        "organization_id": "org-123",
        "password": "secure-password-123",
    }}}


class UserUpdateRequest(BaseModel):
    """User update request."""

    full_name: str | None = Field(default=None, description="Full name", max_length=255)
    role: str | None = Field(default=None, description="User role")
    is_active: bool | None = Field(default=None, description="Active status")
    preferences: dict[str, Any] | None = Field(default=None, description="User preferences")
