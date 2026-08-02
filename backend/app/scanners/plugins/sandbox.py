"""Sandbox for Sentinel SIEM.

Scanner sandbox execution.
"""

from __future__ import annotations

import asyncio
import resource
from typing import Any

import structlog

logger = structlog.get_logger()


class SandboxConfig:
    """Sandbox configuration."""

    def __init__(
        self,
        max_memory_mb: int = 1024,
        max_cpu_time_seconds: int = 300,
        max_wall_time_seconds: int = 600,
        max_file_size_mb: int = 100,
        max_open_files: int = 100,
        network_access: bool = True,
        filesystem_access: bool = True,
        allowed_paths: list[str] | None = None,
        blocked_paths: list[str] | None = None,
    ) -> None:
        """Initialize sandbox config.

        Args:
            max_memory_mb: Maximum memory in MB.
            max_cpu_time_seconds: Maximum CPU time.
            max_wall_time_seconds: Maximum wall time.
            max_file_size_mb: Maximum file size.
            max_open_files: Maximum open files.
            network_access: Allow network access.
            filesystem_access: Allow filesystem access.
            allowed_paths: Allowed filesystem paths.
            blocked_paths: Blocked filesystem paths.
        """
        self.max_memory_mb = max_memory_mb
        self.max_cpu_time_seconds = max_cpu_time_seconds
        self.max_wall_time_seconds = max_wall_time_seconds
        self.max_file_size_mb = max_file_size_mb
        self.max_open_files = max_open_files
        self.network_access = network_access
        self.filesystem_access = filesystem_access
        self.allowed_paths = allowed_paths or []
        self.blocked_paths = blocked_paths or []


class ScannerSandbox:
    """Scanner sandbox.

    Provides isolated execution environment for scanners.

    Example:
        sandbox = ScannerSandbox(config)
        result = await sandbox.execute(scanner_func, context)
    """

    def __init__(self, config: SandboxConfig | None = None) -> None:
        """Initialize sandbox.

        Args:
            config: Sandbox configuration.
        """
        self._config = config or SandboxConfig()

    async def execute(
        self,
        func: Any,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        """Execute function in sandbox.

        Args:
            func: Function to execute.
            *args: Positional arguments.
            **kwargs: Keyword arguments.

        Returns:
            Function result.

        Raises:
            TimeoutError: If execution times out.
            MemoryError: If memory limit exceeded.
        """
        # Apply resource limits
        self._apply_limits()

        # Execute with timeout
        try:
            if asyncio.iscoroutinefunction(func):
                result = await asyncio.wait_for(
                    func(*args, **kwargs),
                    timeout=self._config.max_wall_time_seconds,
                )
            else:
                # Run sync function in executor
                loop = asyncio.get_event_loop()
                result = await asyncio.wait_for(
                    loop.run_in_executor(None, lambda: func(*args, **kwargs)),
                    timeout=self._config.max_wall_time_seconds,
                )
            return result
        except asyncio.TimeoutError:
            logger.warning(
                "sandbox_timeout",
                timeout=self._config.max_wall_time_seconds,
            )
            raise TimeoutError(
                f"Execution timed out after {self._config.max_wall_time_seconds} seconds"
            )
        except MemoryError:
            logger.error("sandbox_memory_exceeded")
            raise
        finally:
            self._reset_limits()

    def _apply_limits(self) -> None:
        """Apply resource limits."""
        try:
            # Set memory limit
            memory_bytes = self._config.max_memory_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))

            # Set CPU time limit
            resource.setrlimit(
                resource.RLIMIT_CPU,
                (self._config.max_cpu_time_seconds, self._config.max_cpu_time_seconds),
            )

            # Set file size limit
            file_size_bytes = self._config.max_file_size_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_FSIZE, (file_size_bytes, file_size_bytes))

            # Set open files limit
            resource.setrlimit(
                resource.RLIMIT_NOFILE,
                (self._config.max_open_files, self._config.max_open_files),
            )
        except (ValueError, resource.error) as e:
            logger.warning(
                "sandbox_limit_error",
                error=str(e),
            )

    def _reset_limits(self) -> None:
        """Reset resource limits to unlimited."""
        try:
            resource.setrlimit(resource.RLIMIT_AS, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
            resource.setrlimit(resource.RLIMIT_CPU, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
            resource.setrlimit(resource.RLIMIT_FSIZE, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
            resource.setrlimit(resource.RLIMIT_NOFILE, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
        except (ValueError, resource.error):
            pass

    def check_path_access(self, path: str) -> bool:
        """Check if path is accessible.

        Args:
            path: Path to check.

        Returns:
            True if accessible.
        """
        if not self._config.filesystem_access:
            return False

        # Check blocked paths
        for blocked in self._config.blocked_paths:
            if path.startswith(blocked):
                return False

        # Check allowed paths (if specified)
        if self._config.allowed_paths:
            for allowed in self._config.allowed_paths:
                if path.startswith(allowed):
                    return True
            return False

        return True
