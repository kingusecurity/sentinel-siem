"""Staging environment settings for Sentinel SIEM.

These settings mirror production with relaxed constraints:
- Production-like logging
- Production security settings
- Smaller resource limits
- Pre-production validation
"""

from __future__ import annotations

from pydantic import model_validator

from app.core.settings.base import BaseAppSettings


class StagingSettings(BaseAppSettings):
    """Staging environment configuration.

    Mirrors production configuration with smaller resource limits
    and additional debug capabilities. Used for pre-production
    validation and QA testing.
    """

    model_config = {"env_prefix": "", "env_file": ".env", "extra": "ignore"}

    def __init__(self, **kwargs: object) -> None:
        """Initialize with staging-specific overrides."""
        staging_overrides = {
            "application__ENV": "staging",
            "application__DEBUG": False,
            "application__LOG_LEVEL": "INFO",
            "application__LOG_FORMAT": "json",
            "api__WORKERS": 2,
            "database__POOL_SIZE": 10,
            "database__MAX_OVERFLOW": 5,
            "database__ECHO": False,
            "jwt__ACCESS_TOKEN_EXPIRE_MINUTES": 30,
            "jwt__REFRESH_TOKEN_EXPIRE_DAYS": 14,
            "password_policy__MIN_LENGTH": 12,
            "account_lockout__ATTEMPTS": 5,
            "account_lockout__DURATION_MINUTES": 15,
            "rate_limit__ENABLED": True,
            "logging__LEVEL": "INFO",
            "logging__FORMAT": "json",
            "logging__REDACT_PII": True,
        }
        for key, value in staging_overrides.items():
            if key not in kwargs:
                kwargs[key] = value
        super().__init__(**kwargs)

    @model_validator(mode="after")
    def validate_staging_environment(self) -> StagingSettings:
        """Ensure staging does not use production-only secrets."""
        # Warn if using placeholder secrets
        placeholder_secrets = {
            "change-me-to-a-random-64-char-string",
            "CHANGE_ME_TO_A_SECURE_RANDOM_64_CHAR_STRING",
        }
        if self.application.SECRET_KEY in placeholder_secrets:
            raise ValueError(
                "Staging must use a real SECRET_KEY, not a placeholder"
            )
        if self.jwt.SECRET_KEY in placeholder_secrets:
            raise ValueError(
                "Staging must use a real JWT_SECRET_KEY, not a placeholder"
            )
        return self
