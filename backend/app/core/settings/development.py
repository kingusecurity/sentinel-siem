"""Development environment settings for Sentinel SIEM.

These settings are optimized for local development:
- Debug mode enabled
- Console logging (human-readable)
- Relaxed security constraints
- Hot-reload friendly
- Verbose SQL logging
"""

from __future__ import annotations

from app.core.settings.base import BaseAppSettings


class DevelopmentSettings(BaseAppSettings):
    """Development environment configuration.

    Inherits all base settings and overrides values appropriate
    for local development. These overrides are applied regardless
    of environment variables, providing safe defaults for dev work.
    """

    model_config = {"env_prefix": "", "env_file": ".env", "extra": "ignore"}

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type,
        **kwargs: object,
    ) -> tuple:
        """Customize source priority for development.

        Priority (highest to lowest):
        1. Environment variables
        2. .env file
        3. Development defaults (this class)
        """
        return (
            kwargs["env_settings"],
            kwargs["dotenv_settings"],
        )

    def __init__(self, **kwargs: object) -> None:
        """Initialize with development-specific overrides."""
        # Development defaults — override before env loading
        dev_overrides = {
            "application__ENV": "development",
            "application__DEBUG": True,
            "application__LOG_LEVEL": "DEBUG",
            "application__LOG_FORMAT": "console",
            "api__WORKERS": 1,
            "database__POOL_SIZE": 5,
            "database__MAX_OVERFLOW": 5,
            "database__ECHO": True,
            "jwt__ACCESS_TOKEN_EXPIRE_MINUTES": 60,
            "jwt__REFRESH_TOKEN_EXPIRE_DAYS": 30,
            "password_policy__MIN_LENGTH": 8,
            "account_lockout__ATTEMPTS": 10,
            "account_lockout__DURATION_MINUTES": 5,
            "rate_limit__ENABLED": False,
            "logging__LEVEL": "DEBUG",
            "logging__FORMAT": "console",
            "logging__REDACT_PII": False,
        }
        for key, value in dev_overrides.items():
            if key not in kwargs:
                kwargs[key] = value
        super().__init__(**kwargs)
