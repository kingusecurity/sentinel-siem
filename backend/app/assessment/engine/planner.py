"""Planner for Sentinel SIEM.

Execution plan generation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

import structlog

from app.assessment.models.assessment import Assessment
from app.assessment.models.target import AssessmentTarget, TargetType
from app.assessment.models.profile import ScannerType
from app.assessment.models.execution import AssessmentExecution
from app.assessment.services.execution_service import ExecutionService

logger = structlog.get_logger()


@dataclass
class ExecutionTask:
    """Single execution task."""

    target_id: str
    target_name: str
    scanner_type: str
    priority: int = 0
    group: str | None = None
    dependencies: list[str] = field(default_factory=list)
    config: dict[str, Any] | None = None


@dataclass
class ExecutionPlan:
    """Execution plan for assessment."""

    assessment_id: str
    tasks: list[ExecutionTask]
    parallel_groups: dict[str, list[ExecutionTask]]
    dependency_graph: dict[str, list[str]]
    estimated_duration: int | None = None

    @property
    def total_tasks(self) -> int:
        """Get total number of tasks."""
        return len(self.tasks)

    @property
    def scanner_types(self) -> list[str]:
        """Get unique scanner types."""
        return list(set(t.scanner_type for t in self.tasks))

    @property
    def target_count(self) -> int:
        """Get unique target count."""
        return len(set(t.target_id for t in self.tasks))


class ExecutionPlanner:
    """Execution plan generator.

    Creates execution plans for assessments.

    Example:
        planner = ExecutionPlanner()
        plan = await planner.create_plan(assessment, targets)
    """

    def __init__(self) -> None:
        """Initialize planner."""
        pass

    async def create_plan(
        self,
        assessment: Assessment,
        targets: list[AssessmentTarget],
    ) -> ExecutionPlan:
        """Create execution plan.

        Args:
            assessment: Assessment.
            targets: Assessment targets.

        Returns:
            Execution plan.
        """
        tasks = []

        # Get scanner types from config or profile
        scanner_types = self._get_scanner_types(assessment)

        # Create tasks for each target/scanner combination
        for target in targets:
            for scanner_type in scanner_types:
                task = ExecutionTask(
                    target_id=str(target.id),
                    target_name=target.name,
                    scanner_type=scanner_type,
                    priority=target.priority,
                    group=target.group,
                    config=self._get_scanner_config(assessment, scanner_type),
                )
                tasks.append(task)

        # Build dependency graph
        dependency_graph = self._build_dependency_graph(tasks)

        # Group for parallel execution
        parallel_groups = self._group_for_parallel_execution(tasks, dependency_graph)

        # Estimate duration
        estimated_duration = self._estimate_duration(tasks)

        plan = ExecutionPlan(
            assessment_id=str(assessment.id),
            tasks=tasks,
            parallel_groups=parallel_groups,
            dependency_graph=dependency_graph,
            estimated_duration=estimated_duration,
        )

        logger.info(
            "execution_plan_created",
            assessment_id=str(assessment.id),
            total_tasks=plan.total_tasks,
            scanner_types=plan.scanner_types,
            target_count=plan.target_count,
        )

        return plan

    async def create_executions(
        self,
        assessment: Assessment,
        plan: ExecutionPlan,
    ) -> list[AssessmentExecution]:
        """Create executions from plan.

        Args:
            assessment: Assessment.
            plan: Execution plan.

        Returns:
            List of created executions.
        """
        executions = []

        for task in plan.tasks:
            # Create execution record
            execution_data = {
                "assessment_id": assessment.id,
                "target_id": task.target_id,
                "scanner_type": task.scanner_type,
                "config": task.config,
            }
            executions.append(execution_data)

        return executions

    def _get_scanner_types(self, assessment: Assessment) -> list[str]:
        """Get scanner types for assessment.

        Args:
            assessment: Assessment.

        Returns:
            List of scanner types.
        """
        # Check assessment config first
        if assessment.config and "scanner_types" in assessment.config:
            return assessment.config["scanner_types"]

        # Check profile
        if assessment.profile and assessment.profile.scanners:
            return [s.get("type") for s in assessment.profile.scanners if s.get("type")]

        # Default scanners based on assessment type
        type_scanners = {
            "quick_scan": [ScannerType.PORT_SCANNER.value, ScannerType.VULNERABILITY_SCANNER.value],
            "full_assessment": [
                ScannerType.PORT_SCANNER.value,
                ScannerType.VULNERABILITY_SCANNER.value,
                ScannerType.WEB_SCANNER.value,
                ScannerType.SSL_SCANNER.value,
                ScannerType.DNS_SCANNER.value,
            ],
            "external_attack_surface": [
                ScannerType.SUBDOMAIN_ENUMERATOR.value,
                ScannerType.PORT_SCANNER.value,
                ScannerType.WEB_SCANNER.value,
                ScannerType.SSL_SCANNER.value,
            ],
            "internal_network": [
                ScannerType.PORT_SCANNER.value,
                ScannerType.VULNERABILITY_SCANNER.value,
            ],
            "web_application": [
                ScannerType.WEB_SCANNER.value,
                ScannerType.SSL_SCANNER.value,
            ],
            "compliance": [ScannerType.COMPLIANCE_SCANNER.value],
        }

        return type_scanners.get(assessment.assessment_type, [ScannerType.PORT_SCANNER.value])

    def _get_scanner_config(
        self,
        assessment: Assessment,
        scanner_type: str,
    ) -> dict[str, Any] | None:
        """Get scanner-specific configuration.

        Args:
            assessment: Assessment.
            scanner_type: Scanner type.

        Returns:
            Scanner configuration.
        """
        if assessment.profile and assessment.profile.scanners:
            for scanner in assessment.profile.scanners:
                if scanner.get("type") == scanner_type:
                    return scanner.get("config")

        if assessment.config and "scanner_config" in assessment.config:
            return assessment.config["scanner_config"].get(scanner_type)

        return None

    def _build_dependency_graph(
        self,
        tasks: list[ExecutionTask],
    ) -> dict[str, list[str]]:
        """Build dependency graph.

        Args:
            tasks: Execution tasks.

        Returns:
            Dependency graph.
        """
        graph: dict[str, list[str]] = {}

        for task in tasks:
            task_key = f"{task.target_id}:{task.scanner_type}"
            graph[task_key] = task.dependencies.copy()

        return graph

    def _group_for_parallel_execution(
        self,
        tasks: list[ExecutionTask],
        dependency_graph: dict[str, list[str]],
    ) -> dict[str, list[ExecutionTask]]:
        """Group tasks for parallel execution.

        Args:
            tasks: Execution tasks.
            dependency_graph: Dependency graph.

        Returns:
            Parallel groups.
        """
        groups: dict[str, list[ExecutionTask]] = {}

        for task in tasks:
            group_key = task.group or "default"
            if group_key not in groups:
                groups[group_key] = []
            groups[group_key].append(task)

        return groups

    def _estimate_duration(self, tasks: list[ExecutionTask]) -> int | None:
        """Estimate total duration in seconds.

        Args:
            tasks: Execution tasks.

        Returns:
            Estimated duration or None.
        """
        if not tasks:
            return None

        # Rough estimates per scanner type (seconds)
        estimates = {
            "port_scanner": 300,
            "vulnerability_scanner": 600,
            "web_scanner": 900,
            "ssl_scanner": 120,
            "dns_scanner": 60,
            "cloud_scanner": 1200,
            "compliance_scanner": 1800,
            "subdomain_enumerator": 300,
        }

        total = 0
        for task in tasks:
            total += estimates.get(task.scanner_type, 300)

        return total
