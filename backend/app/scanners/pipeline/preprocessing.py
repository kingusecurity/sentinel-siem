"""Preprocessing for Sentinel SIEM.

Scanner preprocessing pipeline.
"""

from __future__ import annotations

from typing import Any, Callable

import structlog

from app.scanners.core.context import ScannerContext, ScannerTarget

logger = structlog.get_logger()


class Preprocessor:
    """Preprocessor interface.

    All preprocessors must implement this interface.

    Example:
        class MyPreprocessor(BasePreprocessor):
            async def process(self, context: ScannerContext) -> ScannerContext:
                # Process context
                return context
    """

    async def process(self, context: ScannerContext) -> ScannerContext:
        """Process context.

        Args:
            context: Scanner context.

        Returns:
            Processed context.
        """
        raise NotImplementedError


class TargetFilterPreprocessor(Preprocessor):
    """Target filter preprocessor.

    Filters targets based on criteria.

    Example:
        preprocessor = TargetFilterPreprocessor(
            allowed_types=["single_host", "domain"],
            max_hosts=100,
        )
        context = await preprocessor.process(context)
    """

    def __init__(
        self,
        allowed_types: list[str] | None = None,
        blocked_types: list[str] | None = None,
        max_targets: int | None = None,
        max_hosts: int | None = None,
    ) -> None:
        """Initialize preprocessor.

        Args:
            allowed_types: Allowed target types.
            blocked_types: Blocked target types.
            max_targets: Maximum targets.
            max_hosts: Maximum hosts.
        """
        self._allowed_types = allowed_types
        self._blocked_types = blocked_types or []
        self._max_targets = max_targets
        self._max_hosts = max_hosts

    async def process(self, context: ScannerContext) -> ScannerContext:
        """Process context.

        Args:
            context: Scanner context.

        Returns:
            Processed context.
        """
        filtered_targets = []

        for target in context.targets:
            # Check allowed types
            if self._allowed_types and target.target_type not in self._allowed_types:
                continue

            # Check blocked types
            if target.target_type in self._blocked_types:
                continue

            filtered_targets.append(target)

        # Apply target limit
        if self._max_targets and len(filtered_targets) > self._max_targets:
            filtered_targets = filtered_targets[:self._max_targets]

        # Apply host limit
        if self._max_hosts:
            total_hosts = 0
            limited_targets = []
            for target in filtered_targets:
                if total_hosts + target.host_count > self._max_hosts:
                    break
                total_hosts += target.host_count
                limited_targets.append(target)
            filtered_targets = limited_targets

        # Create new context with filtered targets
        new_context = context.model_copy(update={"targets": filtered_targets})

        logger.debug(
            "targets_filtered",
            original_count=len(context.targets),
            filtered_count=len(filtered_targets),
        )

        return new_context


class TargetDeduplicator(Preprocessor):
    """Target deduplicator.

    Removes duplicate targets.

    Example:
        preprocessor = TargetDeduplicator()
        context = await preprocessor.process(context)
    """

    async def process(self, context: ScannerContext) -> ScannerContext:
        """Process context.

        Args:
            context: Scanner context.

        Returns:
            Processed context.
        """
        seen = set()
        unique_targets = []

        for target in context.targets:
            key = f"{target.target_type}:{target.address}"
            if key not in seen:
                seen.add(key)
                unique_targets.append(target)

        new_context = context.model_copy(update={"targets": unique_targets})

        if len(context.targets) != len(unique_targets):
            logger.debug(
                "targets_deduplicated",
                original_count=len(context.targets),
                unique_count=len(unique_targets),
            )

        return new_context


class TargetPrioritizer(Preprocessor):
    """Target prioritizer.

    Sorts targets by priority.

    Example:
        preprocessor = TargetPrioritizer(descending=True)
        context = await preprocessor.process(context)
    """

    def __init__(self, descending: bool = True) -> None:
        """Initialize preprocessor.

        Args:
            descending: Sort in descending order.
        """
        self._descending = descending

    async def process(self, context: ScannerContext) -> ScannerContext:
        """Process context.

        Args:
            context: Scanner context.

        Returns:
            Processed context.
        """
        sorted_targets = sorted(
            context.targets,
            key=lambda t: t.priority,
            reverse=self._descending,
        )

        return context.model_copy(update={"targets": sorted_targets})


class TargetGrouper(Preprocessor):
    """Target grouper.

    Groups targets by type or group.

    Example:
        preprocessor = TargetGrouper(group_by="target_type")
        context = await preprocessor.process(context)
    """

    def __init__(self, group_by: str = "target_type") -> None:
        """Initialize preprocessor.

        Args:
            group_by: Grouping field.
        """
        self._group_by = group_by

    async def process(self, context: ScannerContext) -> ScannerContext:
        """Process context.

        Args:
            context: Scanner context.

        Returns:
            Processed context.
        """
        # Group targets
        groups: dict[str, list[ScannerTarget]] = {}
        for target in context.targets:
            if self._group_by == "target_type":
                key = target.target_type
            elif self._group_by == "group":
                key = target.group or "default"
            else:
                key = "default"

            if key not in groups:
                groups[key] = []
            groups[key].append(target)

        # Flatten back (maintaining group order)
        grouped_targets = []
        for group_targets in groups.values():
            grouped_targets.extend(group_targets)

        return context.model_copy(update={"targets": grouped_targets})


class PreprocessingPipeline:
    """Preprocessing pipeline.

    Chains multiple preprocessors.

    Example:
        pipeline = PreprocessingPipeline()
        pipeline.add(TargetFilterPreprocessor(allowed_types=["single_host"]))
        pipeline.add(TargetDeduplicator())
        context = await pipeline.process(context)
    """

    def __init__(self) -> None:
        """Initialize pipeline."""
        self._preprocessors: list[Preprocessor] = []

    def add(self, preprocessor: Preprocessor) -> None:
        """Add preprocessor.

        Args:
            preprocessor: Preprocessor to add.
        """
        self._preprocessors.append(preprocessor)

    def remove(self, preprocessor: Preprocessor) -> None:
        """Remove preprocessor.

        Args:
            preprocessor: Preprocessor to remove.
        """
        self._preprocessors.remove(preprocessor)

    async def process(self, context: ScannerContext) -> ScannerContext:
        """Process context through all preprocessors.

        Args:
            context: Scanner context.

        Returns:
            Processed context.
        """
        result = context

        for preprocessor in self._preprocessors:
            result = await preprocessor.process(result)

        return result

    def clear(self) -> None:
        """Clear all preprocessors."""
        self._preprocessors.clear()
