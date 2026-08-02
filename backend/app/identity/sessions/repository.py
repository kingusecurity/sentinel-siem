"""Session Repository for Sentinel SIEM.

Database operations for sessions.
"""

from __future__ import annotations

import uuid
from typing import Any
from datetime import datetime, timezone

from sqlalchemy import select, update, delete, func

from app.identity.models.session import UserSession


class SessionRepository:
    """Repository for session database operations.

    Example:
        repo = SessionRepository(session)
        sessions = await repo.get_user_sessions(user_id)
    """

    def __init__(self, session: Any) -> None:
        """Initialize session repository.

        Args:
            session: Database session.
        """
        self._session = session

    async def create(self, session_data: dict[str, Any]) -> UserSession:
        """Create a new session.

        Args:
            session_data: Session data.

        Returns:
            Created session.
        """
        session = UserSession(**session_data)
        self._session.add(session)
        await self._session.flush()
        return session

    async def get_by_id(self, session_id: uuid.UUID) -> UserSession | None:
        """Get session by ID.

        Args:
            session_id: Session ID.

        Returns:
            Session or None.
        """
        query = select(UserSession).where(UserSession.id == session_id)
        result = await self._session.execute(query)
        return result.scalar_one_or_none()

    async def get_by_token(self, token: str) -> UserSession | None:
        """Get session by token.

        Args:
            token: Session token.

        Returns:
            Session or None.
        """
        query = select(UserSession).where(UserSession.session_token == token)
        result = await self._session.execute(query)
        return result.scalar_one_or_none()

    async def get_user_sessions(
        self,
        user_id: uuid.UUID,
        active_only: bool = True,
    ) -> list[UserSession]:
        """Get sessions for a user.

        Args:
            user_id: User ID.
            active_only: Only active sessions.

        Returns:
            List of sessions.
        """
        query = select(UserSession).where(UserSession.user_id == user_id)

        if active_only:
            query = query.where(
                UserSession.is_active == True,
                UserSession.expires_at > datetime.now(timezone.utc),
            )

        query = query.order_by(UserSession.last_activity_at.desc())

        result = await self._session.execute(query)
        return list(result.scalars().all())

    async def update_activity(self, session_id: uuid.UUID) -> bool:
        """Update session activity.

        Args:
            session_id: Session ID.

        Returns:
            True if updated.
        """
        query = (
            update(UserSession)
            .where(UserSession.id == session_id)
            .values(last_activity_at=datetime.now(timezone.utc))
        )

        result = await self._session.execute(query)
        return result.rowcount > 0

    async def revoke(self, session_id: uuid.UUID, reason: str = "user_logout") -> bool:
        """Revoke a session.

        Args:
            session_id: Session ID.
            reason: Revocation reason.

        Returns:
            True if revoked.
        """
        query = (
            update(UserSession)
            .where(UserSession.id == session_id)
            .values(
                is_active=False,
                revoked_at=datetime.now(timezone.utc),
                revoked_reason=reason,
            )
        )

        result = await self._session.execute(query)
        return result.rowcount > 0

    async def revoke_all_user(
        self,
        user_id: uuid.UUID,
        reason: str = "security",
        except_session: uuid.UUID | None = None,
    ) -> int:
        """Revoke all sessions for a user.

        Args:
            user_id: User ID.
            reason: Revocation reason.
            except_session: Session to keep.

        Returns:
            Number revoked.
        """
        query = (
            update(UserSession)
            .where(
                UserSession.user_id == user_id,
                UserSession.is_active == True,
            )
        )

        if except_session:
            query = query.where(UserSession.id != except_session)

        query = query.values(
            is_active=False,
            revoked_at=datetime.now(timezone.utc),
            revoked_reason=reason,
        )

        result = await self._session.execute(query)
        return result.rowcount

    async def cleanup_expired(self) -> int:
        """Remove expired sessions.

        Returns:
            Number removed.
        """
        query = delete(UserSession).where(
            UserSession.expires_at < datetime.now(timezone.utc),
        )

        result = await self._session.execute(query)
        return result.rowcount

    async def count_active(self, user_id: uuid.UUID) -> int:
        """Count active sessions for a user.

        Args:
            user_id: User ID.

        Returns:
            Active session count.
        """
        query = (
            select(func.count(UserSession.id))
            .where(
                UserSession.user_id == user_id,
                UserSession.is_active == True,
                UserSession.expires_at > datetime.now(timezone.utc),
            )
        )

        result = await self._session.execute(query)
        return result.scalar() or 0
