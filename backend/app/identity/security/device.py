"""Device Tracker for Sentinel SIEM.

Tracks user devices for security monitoring.
"""

from __future__ import annotations

import uuid
from typing import Any
from datetime import datetime, timezone
from dataclasses import dataclass, field

import structlog

logger = structlog.get_logger()


@dataclass
class DeviceInfo:
    """Device information."""

    device_id: str
    device_name: str
    device_type: str
    os_type: str | None = None
    os_version: str | None = None
    browser: str | None = None
    first_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    is_trusted: bool = False
    is_mobile: bool = False


class DeviceTracker:
    """Tracks user devices for security.

    Example:
        tracker = DeviceTracker(redis_client)
        is_known = await tracker.is_known_device(user_id, device_id)
    """

    def __init__(
        self,
        redis_client: Any = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Initialize device tracker.

        Args:
            redis_client: Redis client instance.
            config: Configuration.
        """
        self._redis = redis_client
        self._config = config or {}
        self._prefix = "device:"

    async def track_device(
        self,
        user_id: uuid.UUID,
        device_info: dict[str, Any],
        ip_address: str | None = None,
    ) -> DeviceInfo:
        """Track a device.

        Args:
            user_id: User ID.
            device_info: Device information.
            ip_address: Client IP.

        Returns:
            Device information.
        """
        device_id = device_info.get("device_id", str(uuid.uuid4()))

        device = DeviceInfo(
            device_id=device_id,
            device_name=device_info.get("device_name", "Unknown Device"),
            device_type=device_info.get("device_type", "web"),
            os_type=device_info.get("os_type"),
            os_version=device_info.get("os_version"),
            browser=device_info.get("browser"),
        )

        if self._redis:
            key = f"{self._prefix}{user_id}:{device_id}"
            await self._redis.setex(
                key,
                self._config.get("device_ttl_seconds", 2592000),  # 30 days
                str(device.__dict__),
            )

            # Add to user's device set
            user_key = f"{self._prefix}user:{user_id}"
            await self._redis.sadd(user_key, device_id)

        return device

    async def is_known_device(
        self,
        user_id: uuid.UUID,
        device_id: str,
    ) -> bool:
        """Check if device is known.

        Args:
            user_id: User ID.
            device_id: Device ID.

        Returns:
            True if device is known.
        """
        if self._redis is None:
            return False

        key = f"{self._prefix}{user_id}:{device_id}"
        return await self._redis.exists(key)

    async def get_user_devices(
        self,
        user_id: uuid.UUID,
    ) -> list[DeviceInfo]:
        """Get all devices for a user.

        Args:
            user_id: User ID.

        Returns:
            List of device information.
        """
        if self._redis is None:
            return []

        user_key = f"{self._prefix}user:{user_id}"
        device_ids = await self._redis.smembers(user_key)

        devices = []
        for device_id in device_ids:
            device_id_str = device_id.decode() if isinstance(device_id, bytes) else device_id
            key = f"{self._prefix}{user_id}:{device_id_str}"
            data = await self._redis.get(key)

            if data:
                import ast
                device_data = ast.literal_eval(data)
                devices.append(DeviceInfo(**device_data))

        return devices

    async def revoke_device(
        self,
        user_id: uuid.UUID,
        device_id: str,
    ) -> bool:
        """Revoke a device.

        Args:
            user_id: User ID.
            device_id: Device ID.

        Returns:
            True if revoked.
        """
        if self._redis is None:
            return False

        key = f"{self._prefix}{user_id}:{device_id}"
        user_key = f"{self._prefix}user:{user_id}"

        await self._redis.delete(key)
        await self._redis.srem(user_key, device_id)

        logger.info(
            "Device revoked",
            user_id=str(user_id),
            device_id=device_id,
        )

        return True

    def parse_user_agent(self, user_agent: str) -> dict[str, Any]:
        """Parse user agent string.

        Args:
            user_agent: User agent string.

        Returns:
            Parsed device information.
        """
        info = {
            "browser": None,
            "os_type": None,
            "os_version": None,
            "device_type": "web",
            "is_mobile": False,
        }

        ua_lower = user_agent.lower()

        # Detect browser
        if "chrome" in ua_lower:
            info["browser"] = "Chrome"
        elif "firefox" in ua_lower:
            info["browser"] = "Firefox"
        elif "safari" in ua_lower:
            info["browser"] = "Safari"
        elif "edge" in ua_lower:
            info["browser"] = "Edge"

        # Detect OS
        if "windows" in ua_lower:
            info["os_type"] = "Windows"
        elif "mac" in ua_lower:
            info["os_type"] = "macOS"
        elif "linux" in ua_lower:
            info["os_type"] = "Linux"
        elif "android" in ua_lower:
            info["os_type"] = "Android"
            info["is_mobile"] = True
            info["device_type"] = "mobile"
        elif "ios" in ua_lower or "iphone" in ua_lower:
            info["os_type"] = "iOS"
            info["is_mobile"] = True
            info["device_type"] = "mobile"

        return info
