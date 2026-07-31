"""Sentinel SIEM Configuration Management System.

This package provides a production-ready, type-safe configuration
system built on Pydantic v2. It supports multiple environments,
validation, feature flags, and extensible secret manager integration.

Quick Start:
    from app.core.settings import get_settings, get_feature_flags

    settings = get_settings()
    flags = get_feature_flags()

    # Access configuration
    print(settings.application.ENV)
    print(settings.database.URL)
    print(flags.ENABLE_AI)

Architecture:
    The configuration system is organized into:

    - constants.py: Hard-coded defaults and limits
    - exceptions.py: Typed configuration exceptions
    - validators.py: Reusable validation functions
    - metadata.py: Application metadata (name, version, etc.)
    - feature_flags.py: Feature flag system
    - base.py: Pydantic Settings models (BaseAppSettings)
    - development.py: Development environment overrides
    - testing.py: Testing environment overrides
    - staging.py: Staging environment overrides
    - production.py: Production environment overrides
    - loader.py: Configuration loading strategy

    The loader module provides the public API:
    - load_settings(): Load configuration for an environment
    - get_settings(): Get cached settings (singleton)
    - get_feature_flags(): Get cached feature flags (singleton)

Usage:
    # Load settings (auto-detect environment)
    settings = load_settings()

    # Load settings for a specific environment
    settings = load_settings(environment="production")

    # Override specific settings
    settings = load_settings(api__PORT=9000)

    # Get cached settings (singleton)
    settings = get_settings()

    # Get feature flags
    flags = get_feature_flags()
    if flags.ENABLE_AI:
        initialize_ai_service()
"""

from __future__ import annotations

from typing import Any

from app.core.settings.base import BaseAppSettings
from app.core.settings.constants import (
    APP_DESCRIPTION,
    APP_LICENSE,
    APP_NAME,
    APP_REPOSITORY,
    APP_VENDOR,
    APP_VERSION,
    VALID_ENVIRONMENTS,
)
from app.core.settings.development import DevelopmentSettings
from app.core.settings.exceptions import (
    ConfigurationError,
    ConfigurationFileError,
    EnvironmentError,
    InvalidConfigurationError,
    MissingSettingError,
    SecretError,
)
from app.core.settings.feature_flags import FeatureFlags
from app.core.settings.loader import load_feature_flags, load_settings
from app.core.settings.metadata import AppMetadata, metadata
from app.core.settings.production import ProductionSettings
from app.core.settings.staging import StagingSettings
from app.core.settings.testing import TestingSettings

# Module-level caches for singleton pattern
_settings_cache: BaseAppSettings | None = None
_feature_flags_cache: FeatureFlags | None = None


def get_settings(environment: str | None = None, force_reload: bool = False, **kwargs: Any) -> BaseAppSettings:
    """Get the application settings (singleton pattern).

    Returns a cached settings instance. The first call loads and
    validates the configuration. Subsequent calls return the cached
    instance unless force_reload is True.

    Args:
        environment: Override the environment detection.
        force_reload: Force reload of settings from environment.
        **kwargs: Additional settings overrides.

    Returns:
        A fully validated BaseAppSettings instance.

    Example:
        settings = get_settings()
        settings = get_settings(environment="production")
        settings = get_settings(force_reload=True)
    """
    global _settings_cache  # noqa: PLW0603
    if _settings_cache is None or force_reload:
        _settings_cache = load_settings(environment=environment, **kwargs)
    return _settings_cache


def get_feature_flags(force_reload: bool = False, **kwargs: Any) -> FeatureFlags:
    """Get the feature flags (singleton pattern).

    Returns a cached feature flags instance. The first call loads
    and validates the flags. Subsequent calls return the cached
    instance unless force_reload is True.

    Args:
        force_reload: Force reload of feature flags.
        **kwargs: Additional flag overrides.

    Returns:
        A validated FeatureFlags instance.

    Example:
        flags = get_feature_flags()
        if flags.ENABLE_AI:
            initialize_ai_service()
    """
    global _feature_flags_cache  # noqa: PLW0603
    if _feature_flags_cache is None or force_reload:
        _feature_flags_cache = load_feature_flags(**kwargs)
    return _feature_flags_cache


def reset_settings() -> None:
    """Reset the settings cache. Used for testing only."""
    global _settings_cache, _feature_flags_cache  # noqa: PLW0603
    _settings_cache = None
    _feature_flags_cache = None


__all__ = [
    # Public API
    "get_settings",
    "get_feature_flags",
    "load_settings",
    "load_feature_flags",
    "reset_settings",
    # Settings classes
    "BaseAppSettings",
    "DevelopmentSettings",
    "TestingSettings",
    "StagingSettings",
    "ProductionSettings",
    "FeatureFlags",
    # Metadata
    "AppMetadata",
    "metadata",
    # Constants
    "APP_NAME",
    "APP_VERSION",
    "APP_DESCRIPTION",
    "APP_VENDOR",
    "APP_LICENSE",
    "APP_REPOSITORY",
    "VALID_ENVIRONMENTS",
    # Exceptions
    "ConfigurationError",
    "MissingSettingError",
    "InvalidConfigurationError",
    "EnvironmentError",
    "SecretError",
    "ConfigurationFileError",
]
