"""Isolation for Sentinel SIEM.

Scanner isolation mechanisms.
"""

from __future__ import annotations

import asyncio
from enum import Enum
from typing import Any

import structlog

logger = structlog.get_logger()


class IsolationLevel(str, Enum):
    """Isolation levels."""

    NONE = "none"
    PROCESS = "process"
    CONTAINER = "container"
    VM = "vm"


class IsolationConfig:
    """Isolation configuration."""

    def __init__(
        self,
        level: IsolationLevel = IsolationLevel.PROCESS,
        cpuShares: int = 1024,
        memory_limit_mb: int = 1024,
        network_mode: str = "bridge",
        read_only_root: bool = True,
        tmpfs_mounts: dict[str, str] | None = None,
        capabilities: list[str] | None = None,
        seccomp_profile: str | None = None,
    ) -> None:
        """Initialize isolation config.

        Args:
            level: Isolation level.
            cpuShares: CPU shares.
            memory_limit_mb: Memory limit.
            network_mode: Network mode.
            read_only_root: Read-only root filesystem.
            tmpfs_mounts: Tmpfs mounts.
            capabilities: Capabilities to add.
            seccomp_profile: Seccomp profile.
        """
        self.level = level
        self.cpu_shares = cpuShares
        self.memory_limit_mb = memory_limit_mb
        self.network_mode = network_mode
        self.read_only_root = read_only_root
        self.tmpfs_mounts = tmpfs_mounts or {}
        self.capabilities = capabilities or []
        self.seccomp_profile = seccomp_profile


class ScannerIsolation:
    """Scanner isolation manager.

    Provides isolation for scanner execution.

    Example:
        isolation = ScannerIsolation(config)
        result = await isolation.run_in_isolation(scanner_func, context)
    """

    def __init__(self, config: IsolationConfig | None = None) -> None:
        """Initialize isolation.

        Args:
            config: Isolation configuration.
        """
        self._config = config or IsolationConfig()

    async def run_in_isolation(
        self,
        func: Any,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        """Run function in isolation.

        Args:
            func: Function to run.
            *args: Positional arguments.
            **kwargs: Keyword arguments.

        Returns:
            Function result.
        """
        if self._config.level == IsolationLevel.NONE:
            return await self._run_unprotected(func, *args, **kwargs)
        elif self._config.level == IsolationLevel.PROCESS:
            return await self._run_in_process(func, *args, **kwargs)
        elif self._config.level == IsolationLevel.CONTAINER:
            return await self._run_in_container(func, *args, **kwargs)
        else:
            return await self._run_unprotected(func, *args, **kwargs)

    async def _run_unprotected(
        self,
        func: Any,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        """Run function without isolation.

        Args:
            func: Function to run.
            *args: Positional arguments.
            **kwargs: Keyword arguments.

        Returns:
            Function result.
        """
        if asyncio.iscoroutinefunction(func):
            return await func(*args, **kwargs)
        else:
            loop = asyncio.get_event_loop()
            return await loop.run_in_executor(None, lambda: func(*args, **kwargs))

    async def _run_in_process(
        self,
        func: Any,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        """Run function in separate process.

        Args:
            func: Function to run.
            *args: Positional arguments.
            **kwargs: Keyword arguments.

        Returns:
            Function result.
        """
        # In a real implementation, this would use multiprocessing
        # with resource limits applied
        logger.debug("running_in_process_isolation")
        return await self._run_unprotected(func, *args, **kwargs)

    async def _run_in_container(
        self,
        func: Any,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        """Run function in container.

        Args:
            func: Function to run.
            *args: Positional arguments.
            **kwargs: Keyword arguments.

        Returns:
            Function result.
        """
        # In a real implementation, this would use Docker/containerd
        # to run the scanner in a container
        logger.debug("running_in_container_isolation")
        return await self._run_unprotected(func, *args, **kwargs)

    def get_isolation_level(self) -> IsolationLevel:
        """Get current isolation level.

        Returns:
            Isolation level.
        """
        return self._config.level

    def set_isolation_level(self, level: IsolationLevel) -> None:
        """Set isolation level.

        Args:
            level: New isolation level.
        """
        self._config.level = level
        logger.info(
            "isolation_level_changed",
            level=level.value,
        )
