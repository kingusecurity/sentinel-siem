"""Testing environment settings for Sentinel SIEM.

These settings are optimized for automated testing:
- In-memory or SQLite databases
- Fast timeouts
- Disabled external services
- Deterministic behavior
- No rate limiting
"""

from __future__ import annotations

from pydantic import model_validator

from app.core.settings.base import BaseAppSettings


class TestingSettings(BaseAppSettings):
    """Testing environment configuration.

    Designed for unit tests, integration tests, and CI/CD pipelines.
    Uses SQLite for fast test isolation and disables all external
    service dependencies.
    """

    model_config = {"env_prefix": "", "env_file": ".env", "extra": "ignore"}

    def __init__(self, **kwargs: object) -> None:
        """Initialize with testing-specific overrides."""
        test_overrides = {
            "application__ENV": "testing",
            "application__DEBUG": True,
            "application__SECRET_KEY": "test-secret-key-not-for-production-use-at-all",
            "application__LOG_LEVEL": "WARNING",
            "application__LOG_FORMAT": "console",
            "api__HOST": "127.0.0.1",
            "api__PORT": 8100,
            "api__WORKERS": 1,
            "database__URL": "sqlite+aiosqlite:///test.db",
            "database__POOL_SIZE": 1,
            "database__MAX_OVERFLOW": 0,
            "database__ECHO": False,
            "redis__URL": "redis://localhost:6379/15",
            "celery__BROKER_URL": "redis://localhost:6379/16",
            "celery__RESULT_BACKEND": "redis://localhost:6379/17",
            "jwt__SECRET_KEY": "test-jwt-secret-not-for-production-use-at-all",
            "jwt__ACCESS_TOKEN_EXPIRE_MINUTES": 60,
            "jwt__REFRESH_TOKEN_EXPIRE_DAYS": 30,
            "password_policy__MIN_LENGTH": 8,
            "account_lockout__ATTEMPTS": 100,
            "account_lockout__DURATION_MINUTES": 1,
            "rate_limit__ENABLED": False,
            "logging__LEVEL": "WARNING",
            "logging__FORMAT": "console",
            "logging__REDACT_PII": False,
            "s3__ENDPOINT_URL": "http://localhost:9000",
            "smtp__HOST": "",
        }
        for key, value in test_overrides.items():
            if key not in kwargs:
                kwargs[key] = value
        super().__init__(**kwargs)

    @model_validator(mode="after")
    def validate_testing_environment(self) -> TestingSettings:
        """Additional validation for testing configuration."""
        # Ensure we're not accidentally using production databases
        if "production" in self.database.URL:
            raise ValueError(
                "Testing settings cannot use a production database URL"
            )
        return self
