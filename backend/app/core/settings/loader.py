"""Configuration loader for Sentinel SIEM.

This module provides the central configuration loading strategy.
It detects the environment, loads the appropriate settings class,
and provides extension points for future secret manager integration.

Loading order (highest to lowest priority):
1. Runtime overrides (constructor kwargs)
2. Environment variables
3. .env file (if present)
4. Environment-specific defaults
5. Base class defaults

Extension points for secret managers:
- load_from_vault(): HashiCorp Vault
- load_from_aws_secrets(): AWS Secrets Manager
- load_from_azure_keyvault(): Azure Key Vault
- load_from_gcp_secrets(): GCP Secret Manager
- load_from_docker_secrets(): Docker Secrets

These functions are designed as extension points only — they are NOT
implemented. The architecture is ready for them when needed.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from app.core.settings.base import BaseAppSettings
from app.core.settings.constants import DEFAULT_ENVIRONMENT, VALID_ENVIRONMENTS
from app.core.settings.development import DevelopmentSettings
from app.core.settings.exceptions import ConfigurationError, EnvironmentError
from app.core.settings.feature_flags import FeatureFlags
from app.core.settings.production import ProductionSettings
from app.core.settings.staging import StagingSettings
from app.core.settings.testing import TestingSettings

# Environment-to-class mapping
_ENVIRONMENT_MAP: dict[str, type[BaseAppSettings]] = {
    "development": DevelopmentSettings,
    "testing": TestingSettings,
    "staging": StagingSettings,
    "production": ProductionSettings,
}


def _detect_environment() -> str:
    """Detect the current environment from environment variables.

    Checks SENTINEL_ENV first, then APP_ENV, falling back to
    the default environment.

    Returns:
        The detected environment name.
    """
    env = os.getenv("SENTINEL_ENV", "").strip().lower()
    if not env:
        env = os.getenv("APP_ENV", "").strip().lower()
    if not env:
        env = DEFAULT_ENVIRONMENT
    return env


def _resolve_env_file(environment: str) -> str | None:
    """Resolve the appropriate .env file for the environment.

    Checks for environment-specific .env files in order:
    1. .env.{environment} (e.g., .env.production)
    2. .env (generic fallback)

    Args:
        environment: The environment name.

    Returns:
        Path to the .env file, or None if no file found.
    """
    candidates = [
        Path(f".env.{environment}"),
        Path(".env"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def load_settings(
    environment: str | None = None,
    **kwargs: Any,
) -> BaseAppSettings:
    """Load configuration for the specified environment.

    This is the primary entry point for configuration loading.
    It detects the environment, selects the appropriate settings
    class, and returns a fully validated configuration object.

    Args:
        environment: Override the environment detection. If None,
            the environment is detected from SENTINEL_ENV or APP_ENV.
        **kwargs: Additional settings overrides passed to the
            settings class constructor.

    Returns:
        A fully validated BaseAppSettings instance.

    Raises:
        EnvironmentError: If the environment name is not recognized.
        ConfigurationError: If configuration validation fails.

    Example:
        # Auto-detect environment
        settings = load_settings()

        # Override environment
        settings = load_settings(environment="production")

        # Override specific settings
        settings = load_settings(api__PORT=9000)
    """
    # Resolve environment
    env = environment or _detect_environment()

    if env not in VALID_ENVIRONMENTS:
        raise EnvironmentError(env, VALID_ENVIRONMENT)

    # Get the appropriate settings class
    settings_cls = _ENVIRONMENT_MAP.get(env)
    if settings_cls is None:
        raise ConfigurationError(
            f"No settings class found for environment '{env}'"
        )

    # Resolve .env file
    env_file = _resolve_env_file(env)

    # Load settings with overrides
    try:
        settings = settings_cls(**kwargs)
    except Exception as e:
        raise ConfigurationError(
            f"Failed to load configuration for '{env}': {e}"
        ) from e

    return settings


def load_feature_flags(**kwargs: Any) -> FeatureFlags:
    """Load feature flags from environment variables.

    Feature flags are loaded independently of the main settings
    to allow runtime feature toggling.

    Args:
        **kwargs: Additional flag overrides.

    Returns:
        A validated FeatureFlags instance.
    """
    return FeatureFlags(**kwargs)


def reload_settings(
    settings: BaseAppSettings,
    **overrides: Any,
) -> BaseAppSettings:
    """Reload configuration with runtime overrides.

    This allows overriding specific settings at runtime without
    reloading the entire configuration from environment variables.

    Args:
        settings: The current settings instance.
        **overrides: Settings to override (e.g., api__PORT=9000).

    Returns:
        A new BaseAppSettings instance with overrides applied.
    """
    # Create a new settings instance with overrides
    env = settings.environment
    return load_settings(environment=env, **overrides)


# ── Secret Manager Extension Points ──────────────────────────
# These functions are designed as extension points for future
# integration with external secret managers. They are NOT implemented.
# When needed, implement each function and integrate with load_settings().


def load_from_vault(
    vault_url: str,
    vault_token: str | None = None,
    secret_path: str = "sentinel/siem",
    **kwargs: Any,
) -> dict[str, str]:
    """Load secrets from HashiCorp Vault.

    EXTENSION POINT — Not implemented. When integrating:
    1. Install hvac: pip install hvac
    2. Connect to Vault using the provided URL and token
    3. Read secrets from the specified path
    4. Return a dictionary of key-value pairs

    Args:
        vault_url: Vault server URL.
        vault_token: Authentication token (or use AppRole/Kubernetes auth).
        secret_path: Path to the secret engine.
        **kwargs: Additional Vault client options.

    Returns:
        Dictionary of secret key-value pairs.
    """
    raise NotImplementedError("HashiCorp Vault integration not yet implemented")


def load_from_aws_secrets(
    secret_id: str,
    region_name: str = "us-east-1",
    version_id: str | None = None,
    **kwargs: Any,
) -> dict[str, str]:
    """Load secrets from AWS Secrets Manager.

    EXTENSION POINT — Not implemented. When integrating:
    1. Install boto3: pip install boto3
    2. Use IAM roles or credentials for authentication
    3. Retrieve the secret value by ID
    4. Parse the JSON secret and return key-value pairs

    Args:
        secret_id: The ARN or name of the secret.
        region_name: AWS region where the secret is stored.
        version_id: Specific version of the secret.
        **kwargs: Additional boto3 client options.

    Returns:
        Dictionary of secret key-value pairs.
    """
    raise NotImplementedError("AWS Secrets Manager integration not yet implemented")


def load_from_azure_keyvault(
    vault_url: str,
    credential: Any | None = None,
    **kwargs: Any,
) -> dict[str, str]:
    """Load secrets from Azure Key Vault.

    EXTENSION POINT — Not implemented. When integrating:
    1. Install azure-identity and azure-keyvault-secrets
    2. Authenticate using DefaultAzureCredential or managed identity
    3. List and retrieve secrets from the vault
    4. Return a dictionary of key-value pairs

    Args:
        vault_url: The URL of the Azure Key Vault.
        credential: Azure credential object.
        **kwargs: Additional Azure client options.

    Returns:
        Dictionary of secret key-value pairs.
    """
    raise NotImplementedError("Azure Key Vault integration not yet implemented")


def load_from_gcp_secrets(
    project_id: str,
    secret_id: str,
    version: str = "latest",
    **kwargs: Any,
) -> dict[str, str]:
    """Load secrets from GCP Secret Manager.

    EXTENSION POINT — Not implemented. When integrating:
    1. Install google-cloud-secret-manager
    2. Authenticate using Application Default Credentials
    3. Access the secret by project, ID, and version
    4. Return a dictionary of key-value pairs

    Args:
        project_id: GCP project ID.
        secret_id: The ID of the secret.
        version: Secret version (default: "latest").
        **kwargs: Additional GCP client options.

    Returns:
        Dictionary of secret key-value pairs.
    """
    raise NotImplementedError("GCP Secret Manager integration not yet implemented")


def load_from_docker_secrets(
    secret_dir: str = "/run/secrets",
    **kwargs: Any,
) -> dict[str, str]:
    """Load secrets from Docker Secrets (swarm mode).

    EXTENSION POINT — Not implemented. When integrating:
    1. Read each file in the secret directory
    2. The filename is the key, the file content is the value
    3. Return a dictionary of key-value pairs

    Args:
        secret_dir: Path to the Docker secrets directory.
        **kwargs: Additional options.

    Returns:
        Dictionary of secret key-value pairs.
    """
    raise NotImplementedError("Docker Secrets integration not yet implemented")
