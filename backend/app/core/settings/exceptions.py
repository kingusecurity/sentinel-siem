"""Configuration-specific exceptions for Sentinel SIEM.

These exceptions provide clear, typed error handling for configuration
loading, validation, and access failures. They are designed to be
caught and handled at specific points in the application lifecycle.
"""

from __future__ import annotations


class ConfigurationError(Exception):
    """Base exception for all configuration-related errors.

    All configuration exceptions inherit from this class to allow
    catching any configuration issue with a single handler.
    """

    def __init__(self, message: str = "Configuration error occurred") -> None:
        self.message = message
        super().__init__(self.message)


class MissingSettingError(ConfigurationError):
    """Raised when a required configuration setting is not provided.

    This typically indicates an incomplete .env file, missing environment
    variable, or misconfigured secret manager integration.
    """

    def __init__(self, setting_name: str, source: str = "environment") -> None:
        self.setting_name = setting_name
        self.source = source
        message = f"Required setting '{setting_name}' is missing from {source}"
        super().__init__(message)


class InvalidConfigurationError(ConfigurationError):
    """Raised when a configuration value fails validation.

    Use this when a value is present but does not meet the required
    format, range, or constraint (e.g., invalid URL, port out of range).
    """

    def __init__(self, setting_name: str, value: str, reason: str) -> None:
        self.setting_name = setting_name
        self.value = value
        self.reason = reason
        message = f"Invalid value for '{setting_name}': {reason}"
        super().__init__(message)


class EnvironmentError(ConfigurationError):
    """Raised when the environment name is invalid or inconsistent.

    This occurs when SENTINEL_ENV contains an unrecognized value or
    when environment-specific configuration conflicts are detected.
    """

    def __init__(self, environment: str, valid_environments: list[str]) -> None:
        self.environment = environment
        self.valid_environments = valid_environments
        envs = ", ".join(valid_environments)
        message = (
            f"Invalid environment '{environment}'. "
            f"Must be one of: {envs}"
        )
        super().__init__(message)


class SecretError(ConfigurationError):
    """Raised when a secret value fails security requirements.

    This occurs when secrets (JWT keys, database passwords, etc.)
    do not meet minimum length, complexity, or format requirements.
    """

    def __init__(self, secret_name: str, reason: str) -> None:
        self.secret_name = secret_name
        self.reason = reason
        message = f"Secret '{secret_name}' failed security check: {reason}"
        super().__init__(message)


class ConfigurationFileError(ConfigurationError):
    """Raised when a configuration file cannot be loaded or parsed.

    This covers missing .env files, malformed YAML/TOML, or
    inaccessible file paths.
    """

    def __init__(self, file_path: str, reason: str) -> None:
        self.file_path = file_path
        self.reason = reason
        message = f"Configuration file '{file_path}' error: {reason}"
        super().__init__(message)
