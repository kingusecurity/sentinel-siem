"""Container validation for Sentinel SIEM.

Validates the DI container configuration: checks for missing
registrations, circular dependencies, invalid scopes, and
provider conflicts. Returns a list of issues for diagnostics.
"""

from __future__ import annotations

from typing import Any

from app.core.bootstrap.constants import Lifetime
from app.core.bootstrap.exceptions import ValidationError


class ContainerValidator:
    """Validates the DI container configuration.

    Performs static analysis of registrations to detect
    configuration errors before runtime.

    Example:
        validator = ContainerValidator(container)
        issues = validator.validate()
        if issues:
            print(f"Found {len(issues)} issues")
    """

    def __init__(self, container: Any) -> None:
        """Initialize the validator.

        Args:
            container: The ServiceContainer to validate.
        """
        self._container = container

    def validate(self) -> list[str]:
        """Run all validation checks.

        Returns:
            List of issue descriptions (empty if valid).
        """
        issues: list[str] = []
        issues.extend(self._check_duplicate_registrations())
        issues.extend(self._check_circular_dependencies())
        issues.extend(self._check_missing_implementations())
        issues.extend(self._check_invalid_lifetimes())
        issues.extend(self._check_scope_consistency())
        return issues

    def validate_strict(self) -> None:
        """Validate strictly — raise ValidationError if any issues.

        Raises:
            ValidationError: If validation fails.
        """
        issues = self.validate()
        if issues:
            raise ValidationError(issues)

    def _check_duplicate_registrations(self) -> list[str]:
        """Check for duplicate registrations of the same type."""
        issues: list[str] = []
        registrations = self._container._registry.get_all_registrations()

        seen: dict[tuple, list] = {}
        for reg in registrations:
            key = (reg.service_type, reg.name)
            if key not in seen:
                seen[key] = []
            seen[key].append(reg)

        for key, regs in seen.items():
            if len(regs) > 1:
                type_name = key[0].__name__
                name_str = f"::{key[1]}" if key[1] else ""
                issues.append(
                    f"Duplicate registration for {type_name}{name_str} "
                    f"({len(regs)} registrations)"
                )

        return issues

    def _check_circular_dependencies(self) -> list[str]:
        """Check for potential circular dependencies.

        Note: This is a static check based on type annotations.
        Actual circular dependencies are detected at resolution time.
        """
        issues: list[str] = []
        # This is a placeholder for future static analysis
        # of constructor dependencies
        return issues

    def _check_missing_implementations(self) -> list[str]:
        """Check for registrations where the implementation is missing."""
        issues: list[str] = []
        registrations = self._container._registry.get_all_registrations()

        for reg in registrations:
            if reg.kind == "service" and reg.implementation_type is None:
                issues.append(
                    f"No implementation registered for {reg.service_type.__name__}"
                )

        return issues

    def _check_invalid_lifetimes(self) -> list[str]:
        """Check for invalid lifetime configurations."""
        issues: list[str] = []
        registrations = self._container._registry.get_all_registrations()

        valid_lifetimes = {Lifetime.SINGLETON, Lifetime.SCOPED, Lifetime.TRANSIENT}
        for reg in registrations:
            if reg.lifetime not in valid_lifetimes:
                issues.append(
                    f"Invalid lifetime '{reg.lifetime}' for {reg.service_type.__name__}"
                )

        return issues

    def _check_scope_consistency(self) -> list[str]:
        """Check for scope consistency issues."""
        issues: list[str] = []
        # Placeholder for scope consistency checks
        return issues

    def get_dependency_graph(self) -> dict[str, list[str]]:
        """Build a dependency graph from registrations.

        Returns:
            Dictionary mapping service names to their dependencies.
        """
        graph: dict[str, list[str]] = {}
        registrations = self._container._registry.get_all_registrations()

        for reg in registrations:
            service_name = reg.service_type.__name__
            deps: list[str] = []

            if reg.implementation_type and reg.implementation_type is not reg.service_type:
                import inspect
                try:
                    sig = inspect.signature(reg.implementation_type.__init__)
                    for param_name, param in sig.parameters.items():
                        if param_name == "self":
                            continue
                        if param.annotation is not inspect.Parameter.empty:
                            deps.append(param.annotation.__name__)
                except (ValueError, TypeError):
                    pass

            graph[service_name] = deps

        return graph
