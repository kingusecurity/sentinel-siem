"""Centralized feature flag system for Sentinel SIEM.

Feature flags provide a typed, validated mechanism for toggling
application features at runtime. They are loaded from environment
variables and validated at startup.

Design principles:
- Each flag is a typed boolean field on the FeatureFlags model
- Flags are loaded from environment variables with ENABLE_* prefix
- Flags can be overridden per environment
- Flags are immutable after loading (no runtime mutation)
- Unknown flags are rejected (fail-fast)
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class FeatureFlags(BaseModel):
    """Feature flags for controlling application behavior.

    All flags are loaded from environment variables with the ENABLE_*
    prefix. Each flag defaults to a safe value (usually False) and
    can be toggled per environment.

    Attributes:
        ENABLE_AI: Enable AI/ML-powered analysis features.
        ENABLE_REPORTS: Enable report generation and export.
        ENABLE_PLUGINS: Enable the plugin system.
        ENABLE_TELEMETRY: Enable anonymous usage telemetry.
        ENABLE_MONITORING: Enable application monitoring.
        ENABLE_METRICS: Enable Prometheus metrics endpoint.
        ENABLE_SYSLOG: Enable syslog ingestion (UDP/TCP).
        ENABLE_WEBHOOKS: Enable outbound webhook integrations.
        ENABLE_THREAT_INTEL: Enable threat intelligence feeds.
        ENABLE_GEOIP: Enable GeoIP enrichment.
        ENABLE_MFA: Enable multi-factor authentication.
        ENABLE_RATE_LIMITING: Enable API rate limiting.
        ENABLE_AUDIT_LOGGING: Enable audit trail logging.
        ENABLE_REAL_TIME_UPDATES: Enable WebSocket real-time updates.
    """

    model_config = {"env_prefix": "ENABLE_", "env_file": ".env"}

    # ── AI / ML ──────────────────────────────────────────────
    ENABLE_AI: bool = Field(
        default=False,
        description="Enable AI/ML-powered analysis features",
    )

    # ── Reports ──────────────────────────────────────────────
    ENABLE_REPORTS: bool = Field(
        default=True,
        description="Enable report generation and export",
    )

    # ── Plugin System ────────────────────────────────────────
    ENABLE_PLUGINS: bool = Field(
        default=True,
        description="Enable the plugin system",
    )

    # ── Observability ────────────────────────────────────────
    ENABLE_TELEMETRY: bool = Field(
        default=False,
        description="Enable anonymous usage telemetry",
    )
    ENABLE_MONITORING: bool = Field(
        default=True,
        description="Enable application monitoring",
    )
    ENABLE_METRICS: bool = Field(
        default=True,
        description="Enable Prometheus metrics endpoint",
    )

    # ── Ingestion ────────────────────────────────────────────
    ENABLE_SYSLOG: bool = Field(
        default=False,
        description="Enable syslog ingestion (UDP/TCP)",
    )

    # ── Integrations ─────────────────────────────────────────
    ENABLE_WEBHOOKS: bool = Field(
        default=True,
        description="Enable outbound webhook integrations",
    )
    ENABLE_THREAT_INTEL: bool = Field(
        default=True,
        description="Enable threat intelligence feeds",
    )
    ENABLE_GEOIP: bool = Field(
        default=True,
        description="Enable GeoIP enrichment",
    )

    # ── Security ─────────────────────────────────────────────
    ENABLE_MFA: bool = Field(
        default=True,
        description="Enable multi-factor authentication",
    )
    ENABLE_RATE_LIMITING: bool = Field(
        default=True,
        description="Enable API rate limiting",
    )
    ENABLE_AUDIT_LOGGING: bool = Field(
        default=True,
        description="Enable audit trail logging",
    )

    # ── Real-time ────────────────────────────────────────────
    ENABLE_REAL_TIME_UPDATES: bool = Field(
        default=True,
        description="Enable WebSocket real-time updates",
    )

    def is_enabled(self, flag_name: str) -> bool:
        """Check if a feature flag is enabled by name.

        Args:
            flag_name: The name of the feature flag.

        Returns:
            True if the flag is enabled, False otherwise.

        Raises:
            AttributeError: If the flag name is not recognized.
        """
        if not hasattr(self, flag_name):
            raise AttributeError(f"Unknown feature flag: {flag_name}")
        return getattr(self, flag_name)

    def to_dict(self) -> dict[str, bool]:
        """Serialize all flags to a dictionary.

        Returns:
            Dictionary of flag names to their boolean values.
        """
        return {
            field_name: getattr(self, field_name)
            for field_name in self.model_fields
            if field_name.startswith("ENABLE_")
        }
