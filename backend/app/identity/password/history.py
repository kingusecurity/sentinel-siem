"""Password History for Sentinel SIEM.

Tracks password history for reuse prevention.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import Column, String, DateTime, ForeignKey, Integer, Index
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from app.infrastructure.database.base import Base, TimestampMixin
from app.identity.password.argon2 import Argon2Hasher


class PasswordHistoryEntry(Base, TimestampMixin):
    """Password history entry model."""

    __tablename__ = "identity_password_history"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("identity_users.id"), nullable=False)
    password_hash = Column(String(255), nullable=False)
    version = Column(Integer, nullable=False)

    # Relationships
    user = relationship("User", back_populates="password_history")

    __table_args__ = (
        Index("ix_password_history_user", "user_id"),
    )


class PasswordHistoryManager:
    """Manages password history for reuse prevention.

    Example:
        history = PasswordHistoryManager(session, policy)
        is_reused = await history.check_reuse(user_id, "new_password")
    """

    def __init__(self, session: Any, policy: Any = None) -> None:
        """Initialize password history manager.

        Args:
            session: Database session.
            policy: Password policy.
        """
        self._session = session
        self._policy = policy
        self._hasher = Argon2Hasher()

    async def check_reuse(
        self,
        user_id: uuid.UUID,
        new_password: str,
    ) -> bool:
        """Check if password was recently used.

        Args:
            user_id: User ID.
            new_password: New password to check.

        Returns:
            True if password was recently used.
        """
        if not self._policy or self._policy.history_count == 0:
            return False

        # Get recent password hashes
        query = (
            select(PasswordHistoryEntry)
            .where(PasswordHistoryEntry.user_id == user_id)
            .order_by(PasswordHistoryEntry.version.desc())
            .limit(self._policy.history_count)
        )

        result = await self._session.execute(query)
        entries = result.scalars().all()

        # Check against each historical hash
        for entry in entries:
            if self._hasher.verify(entry.password_hash, new_password):
                return True

        return False

    async def record_password(
        self,
        user_id: uuid.UUID,
        password: str,
    ) -> None:
        """Record a new password in history.

        Args:
            user_id: User ID.
            password: Plain text password to record.
        """
        # Get current max version
        query = (
            select(func.max(PasswordHistoryEntry.version))
            .where(PasswordHistoryEntry.user_id == user_id)
        )
        result = await self._session.execute(query)
        max_version = result.scalar() or 0

        # Create new entry
        entry = PasswordHistoryEntry(
            user_id=user_id,
            password_hash=self._hasher.hash(password),
            version=max_version + 1,
        )
        self._session.add(entry)

        # Trim old entries if needed
        if self._policy and self._policy.history_count > 0:
            await self._trim_history(user_id)

    async def _trim_history(self, user_id: uuid.UUID) -> None:
        """Trim password history to policy limit.

        Args:
            user_id: User ID.
        """
        # Get entries beyond limit
        subquery = (
            select(PasswordHistoryEntry.id)
            .where(PasswordHistoryEntry.user_id == user_id)
            .order_by(PasswordHistoryEntry.version.desc())
            .offset(self._policy.history_count)
            .subquery()
        )

        # Delete old entries
        delete_query = (
            delete(PasswordHistoryEntry)
            .where(PasswordHistoryEntry.id.in_(select(subquery.c.id)))
        )
        await self._session.execute(delete_query)

    async def get_history(
        self,
        user_id: uuid.UUID,
        limit: int | None = None,
    ) -> list[PasswordHistoryEntry]:
        """Get password history for a user.

        Args:
            user_id: User ID.
            limit: Maximum entries to return.

        Returns:
            List of password history entries.
        """
        query = (
            select(PasswordHistoryEntry)
            .where(PasswordHistoryEntry.user_id == user_id)
            .order_by(PasswordHistoryEntry.version.desc())
        )

        if limit:
            query = query.limit(limit)

        result = await self._session.execute(query)
        return list(result.scalars().all())
