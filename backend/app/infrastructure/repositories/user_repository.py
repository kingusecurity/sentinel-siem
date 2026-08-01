"""User Repository for Sentinel SIEM.

Implements the user repository using SQLAlchemy.
"""

from __future__ import annotations

import uuid
from typing import AsyncIterator

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.entities.user import User, UserId, UserRole
from app.domain.value_objects.email import Email
from app.infrastructure.models.user import UserModel


class SqlAlchemyUserRepository:
    """SQLAlchemy implementation of user repository."""

    def __init__(self, session: AsyncSession) -> None:
        """Initialize the repository."""
        self._session = session

    async def find_by_id(self, user_id: UserId) -> User | None:
        """Find a user by ID."""
        stmt = select(UserModel).where(
            UserModel.id == uuid.UUID(str(user_id)),
            UserModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model is None:
            return None

        return self._to_domain(model)

    async def find_by_email(self, email: Email) -> User | None:
        """Find a user by email."""
        stmt = select(UserModel).where(
            UserModel.email == str(email),
            UserModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model is None:
            return None

        return self._to_domain(model)

    async def save(self, user: User) -> None:
        """Save a user."""
        existing_stmt = select(UserModel).where(
            UserModel.id == uuid.UUID(str(user.id))
        )
        result = await self._session.execute(existing_stmt)
        existing = result.scalar_one_or_none()

        if existing:
            self._update_model(existing, user)
        else:
            model = self._to_model(user)
            self._session.add(model)

        await self._session.flush()

    async def delete(self, user_id: UserId) -> None:
        """Soft delete a user."""
        stmt = select(UserModel).where(
            UserModel.id == uuid.UUID(str(user_id))
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()

        if model:
            model.soft_delete()
            await self._session.flush()

    async def find_all(self) -> AsyncIterator[User]:
        """Find all users."""
        stmt = select(UserModel).where(UserModel.deleted_at.is_(None))
        result = await self._session.execute(stmt)

        for model in result.scalars():
            yield self._to_domain(model)

    async def count(self) -> int:
        """Count total users."""
        stmt = select(func.count()).select_from(UserModel).where(
            UserModel.deleted_at.is_(None)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one()

    async def exists_by_id(self, user_id: UserId) -> bool:
        """Check if a user exists."""
        stmt = select(func.count()).select_from(UserModel).where(
            UserModel.id == uuid.UUID(str(user_id)),
            UserModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one() > 0

    async def exists_by_email(self, email: Email) -> bool:
        """Check if a user with email exists."""
        stmt = select(func.count()).select_from(UserModel).where(
            UserModel.email == str(email),
            UserModel.deleted_at.is_(None),
        )
        result = await self._session.execute(stmt)
        return result.scalar_one() > 0

    def _to_domain(self, model: UserModel) -> User:
        """Convert ORM model to domain entity."""
        roles = []
        if model.roles_json:
            for role_str in model.roles_json:
                try:
                    roles.append(UserRole(role_str))
                except ValueError:
                    pass

        user = User(
            id=UserId(str(model.id)),
            email=Email(model.email),
            name=model.name,
            roles=roles,
            is_active=model.is_active,
            last_login_at=model.last_login_at,
            created_at=model.created_at,
            updated_at=model.updated_at,
        )
        user._version = model.version
        return user

    def _to_model(self, entity: User) -> UserModel:
        """Convert domain entity to ORM model."""
        return UserModel(
            id=uuid.UUID(str(entity.id)),
            email=str(entity.email),
            name=entity.name,
            roles_json=[r.value for r in entity.roles],
            is_active=entity.is_active,
            last_login_at=entity.last_login_at,
            created_at=entity.created_at,
            updated_at=entity.updated_at,
            version=entity.version,
        )

    def _update_model(self, model: UserModel, entity: User) -> None:
        """Update ORM model from domain entity."""
        model.email = str(entity.email)
        model.name = entity.name
        model.roles_json = [r.value for r in entity.roles]
        model.is_active = entity.is_active
        model.last_login_at = entity.last_login_at
        model.updated_at = entity.updated_at
        model.version = entity.version
