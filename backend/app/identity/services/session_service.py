"""Session Service for Sentinel SIEM.

User session management operations.
"""

from __future__ import annotations

import uuid
from typing import Any
from datetime import datetime, timezone, timedelta

import structlog

from app.identity.models.session import UserSession
from app.identity.audit.audit_logger import AuditLogger
from app.identity.audit.events import AuditEventType

logger = structlog.get_logger()


class SessionService:
    """Manages user sessions.

    Example:
        session_service = SessionService(session, config)
        session = await session_service.create_session(user_id, device_info)
    """

    def __init__(
        self,
        session: Any,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Initialize session service.

        Args:
            session: Database session.
            config: Service configuration.
        """
        self._session = session
        self._config = config or {}
        self._audit_logger: AuditLogger | None = None

    async def create_session(
        self,
        user_id: uuid.UUID,
        ip_address: str | None = None,
        user_agent: str | None = None,
        device_info: dict | None = None,
    ) -> UserSession:
        """Create a new user session.

        Args:
            user_id: User ID.
            ip_address: Client IP.
            user_agent: Client user agent.
            device_info: Device information.

        Returns:
            Created session.
        """
        import secrets

        session_token = secrets.token_urlsafe(32)
        session_duration_hours = self._config.get("session_duration_hours", 24)

        session = UserSession.create(
            user_id=user_id,
            session_token=session_token,
            ip_address=ip_address,
            user_agent=user_agent,
            device_info=device_info,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=session_duration_hours),
        )

        self._session.add(session)
        await self._session.commit()

        # Audit log
        if self._audit_logger:
            await self._audit_logger.log(
                event_type=AuditEventType.SESSION_CREATED,
                user_id=user_id,
                ip_address=ip_address,
                details={"session_id": str(session.id)},
            )

        logger.info(
            "Session created",
            user_id=str(user_id),
            session_id=str(session.id),
        )

        return session

    async def get_session(self, session_id: uuid.UUID) -> UserSession | None:
        """Get session by ID.

        Args:
            session_id: Session ID.

        Returns:
            Session or None.
        """
        from sqlalchemy import select

        query = select(UserSession).where(UserSession.id == session_id)
        result = await self._session.execute(query)
        return result.scalar_one_or_none()

    async def get_user_sessions(
        self,
        user_id: uuid.UUID,
        active_only: bool = True,
    ) -> list[UserSession]:
        """Get all sessions for a user.

        Args:
            user_id: User ID.
            active_only: Only return active sessions.

        Returns:
            List of sessions.
        """
        from sqlalchemy import select

        query = select(UserSession).where(UserSession.user_id == user_id)

        if active_only:
            query = query.where(
                UserSession.is_active == True,
                UserSession.expires_at > datetime.now(timezone.utc),
            )

        query = query.order_by(UserSession.last_activity_at.desc())

        result = await self._session.execute(query)
        return list(result.scalars().all())

    async def revoke_session(
        self,
        session_id: uuid.UUID,
        reason: str = "user_logout",
    ) -> bool:
        """Revoke a session.

        Args:
            session_id: Session ID.
            reason: Revocation reason.

        Returns:
            True if revoked.
        """
        session = await self.get_session(session_id)
        if session is None:
            return False

        session.revoke(reason=reason)

        # Audit log
        if self._audit_logger:
            await self._audit_logger.log(
                event_type=AuditEventType.SESSION_REVOKED,
                user_id=session.user_id,
                details={"session_id": str(session_id), "reason": reason},
            )

        await self._session.commit()

        logger.info(
            "Session revoked",
            session_id=str(session_id),
            reason=reason,
        )

        return True

    async def revoke_all_user_sessions(
        self,
        user_id: uuid.UUID,
        reason: str = "security",
        except_session: uuid.UUID | None = None,
    ) -> int:
        """Revoke all sessions for a user.

        Args:
            user_id: User ID.
            reason: Revocation reason.
            except_session: Session to keep active.

        Returns:
            Number of sessions revoked.
        """
        from sqlalchemy import update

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

        # Audit log
        if self._audit_logger:
            await self._audit_logger.log(
                event_type=AuditEventType.SESSION_REVOKED,
                user_id=user_id,
                details={"reason": reason, "count": result.rowcount},
            )

        await self._session.commit()

        return result.rowcount

    async def update_activity(
        self,
        session_id: uuid.UUID,
    ) -> None:
        """Update session activity timestamp.

        Args:
            session_id: Session ID.
        """
        session = await self.get_session(session_id)
        if session and session.is_valid:
            session.record_activity()
            await self._session.commit()

    async def cleanup_expired_sessions(self) -> int:
        """Cleanup expired sessions.

        Returns:
            Number of sessions cleaned up.
        """
        from sqlalchemy import delete

        query = delete(UserSession).where(
            UserSession.expires_at < datetime.now(timezone.utc),
            UserSession.is_active == True,
        )

        result = await self._session.execute(query)
        await self._session.commit()

        if result.rowcount > 0:
            logger.info("Expired sessions cleaned up", count=result.rowcount)

        return result.rowcount

    async def get_session_stats(self, user_id: uuid.UUID) -> dict[str, Any]:
        """Get session statistics for a user.

        Args:
            user_id: User ID.

        Returns:
            Session statistics.
        """
        sessions = await self.get_user_sessions(user_id, active_only=False)

        active = [s for s in sessions if s.is_valid]
        revoked = [s for s in sessions if s.revoked_at is not None]

        return {
            "total": len(sessions),
            "active": len(active),
            "revoked": len(revoked),
            "last_activity": active[0].last_activity_at if active else None,
        }
