"""Permission Cache for Sentinel SIEM.

Caches permission decisions for performance.
"""

from __future__ import annotations

import json
from typing import Any

import structlog

logger = structlog.get_logger()


class PermissionCache:
    """Caches permission decisions.

    Example:
        cache = PermissionCache(redis_client)
        await cache.set_permissions(user_id, permissions)
        permissions = await cache.get_permissions(user_id)
    """

    def __init__(
        self,
        redis_client: Any = None,
        default_ttl: int = 300,
    ) -> None:
        """Initialize permission cache.

        Args:
            redis_client: Redis client instance.
            default_ttl: Default cache TTL in seconds.
        """
        self._redis = redis_client
        self._default_ttl = default_ttl
        self._prefix = "authz:"

    async def get_permissions(
        self,
        user_id: str,
        organization_id: str | None = None,
    ) -> list[str] | None:
        """Get cached permissions.

        Args:
            user_id: User ID.
            organization_id: Organization ID.

        Returns:
            Cached permissions or None.
        """
        if self._redis is None:
            return None

        key = self._make_key("permissions", user_id, organization_id)
        cached = await self._redis.get(key)

        if cached:
            try:
                return json.loads(cached)
            except (json.JSONDecodeError, TypeError):
                return None

        return None

    async def set_permissions(
        self,
        user_id: str,
        permissions: list[str],
        organization_id: str | None = None,
        ttl: int | None = None,
    ) -> None:
        """Cache permissions.

        Args:
            user_id: User ID.
            permissions: Permissions to cache.
            organization_id: Organization ID.
            ttl: Cache TTL.
        """
        if self._redis is None:
            return

        key = self._make_key("permissions", user_id, organization_id)
        value = json.dumps(permissions)
        await self._redis.setex(key, ttl or self._default_ttl, value)

    async def get_roles(
        self,
        user_id: str,
        organization_id: str | None = None,
    ) -> list[str] | None:
        """Get cached roles.

        Args:
            user_id: User ID.
            organization_id: Organization ID.

        Returns:
            Cached roles or None.
        """
        if self._redis is None:
            return None

        key = self._make_key("roles", user_id, organization_id)
        cached = await self._redis.get(key)

        if cached:
            try:
                return json.loads(cached)
            except (json.JSONDecodeError, TypeError):
                return None

        return None

    async def set_roles(
        self,
        user_id: str,
        roles: list[str],
        organization_id: str | None = None,
        ttl: int | None = None,
    ) -> None:
        """Cache roles.

        Args:
            user_id: User ID.
            roles: Roles to cache.
            organization_id: Organization ID.
            ttl: Cache TTL.
        """
        if self._redis is None:
            return

        key = self._make_key("roles", user_id, organization_id)
        value = json.dumps(roles)
        await self._redis.setex(key, ttl or self._default_ttl, value)

    async def get_decision(
        self,
        context: Any,
    ) -> Any:
        """Get cached decision.

        Args:
            context: Authorization context.

        Returns:
            Cached decision or None.
        """
        if self._redis is None:
            return None

        key = self._make_decision_key(context)
        cached = await self._redis.get(key)

        if cached:
            try:
                from app.authorization.engine.decision import AuthorizationDecision, Decision
                data = json.loads(cached)
                return AuthorizationDecision(
                    decision=Decision(data["decision"]),
                    reason=data.get("reason", ""),
                    policy_id=data.get("policy_id"),
                )
            except (json.JSONDecodeError, TypeError, KeyError):
                return None

        return None

    async def set_decision(
        self,
        context: Any,
        decision: Any,
    ) -> None:
        """Cache a decision.

        Args:
            context: Authorization context.
            decision: Decision to cache.
        """
        if self._redis is None:
            return

        key = self._make_decision_key(context)
        value = json.dumps(decision.to_dict())
        await self._redis.setex(key, decision.cache_ttl, value)

    async def invalidate_user(self, user_id: str) -> int:
        """Invalidate all cached data for a user.

        Args:
            user_id: User ID.

        Returns:
            Number of keys invalidated.
        """
        if self._redis is None:
            return 0

        pattern = f"{self._prefix}*:{user_id}:*"
        keys = await self._redis.keys(pattern)

        if keys:
            await self._redis.delete(*keys)
            logger.info(
                "Cache invalidated",
                user_id=user_id,
                keys_count=len(keys),
            )
            return len(keys)

        return 0

    async def clear(self) -> None:
        """Clear all authorization cache."""
        if self._redis is None:
            return

        pattern = f"{self._prefix}*"
        keys = await self._redis.keys(pattern)

        if keys:
            await self._redis.delete(*keys)
            logger.info("Authorization cache cleared", keys_count=len(keys))

    def _make_key(
        self,
        prefix: str,
        user_id: str,
        organization_id: str | None,
    ) -> str:
        """Make cache key.

        Args:
            prefix: Key prefix.
            user_id: User ID.
            organization_id: Organization ID.

        Returns:
            Cache key.
        """
        org_part = organization_id or "global"
        return f"{self._prefix}{prefix}:{user_id}:{org_part}"

    def _make_decision_key(self, context: Any) -> str:
        """Make decision cache key.

        Args:
            context: Authorization context.

        Returns:
            Cache key.
        """
        parts = [
            context.user_id,
            context.resource.type.value if context.resource else "none",
            context.resource.id if context.resource else "none",
            context.action.value if context.action else "none",
        ]
        return f"{self._prefix}decision:{':'.join(parts)}"
