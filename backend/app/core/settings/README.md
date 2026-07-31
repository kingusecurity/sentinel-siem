# Sentinel SIEM Configuration Management

## Overview

Production-ready, type-safe configuration management system built on Pydantic v2 / pydantic-settings. Supports multiple environments, validation, feature flags, and extensible secret manager integration.

## Architecture

```
backend/app/core/settings/
├── __init__.py          # Public API and exports
├── base.py              # Pydantic Settings models (BaseAppSettings)
├── constants.py         # Hard-coded defaults and limits
├── development.py       # Development environment overrides
├── exceptions.py        # Typed configuration exceptions
├── feature_flags.py     # Feature flag system
├── loader.py            # Configuration loading strategy
├── metadata.py          # Application metadata
├── production.py        # Production environment overrides
├── staging.py           # Staging environment overrides
├── testing.py           # Testing environment overrides
└── validators.py        # Reusable validation functions
```

## Quick Start

```python
from app.core.settings import get_settings, get_feature_flags

# Load settings (auto-detects environment from SENTINEL_ENV or APP_ENV)
settings = get_settings()

# Access configuration values
print(settings.application.ENV)          # "development"
print(settings.application.DEBUG)        # True
print(settings.api.PORT)                 # 8000
print(settings.database.URL)             # "postgresql+asyncpg://..."
print(settings.logging.LEVEL)            # "INFO"

# Get feature flags
flags = get_feature_flags()
if flags.ENABLE_AI:
    initialize_ai_service()
```

## Configuration Hierarchy

Settings are loaded in priority order (highest to lowest):

1. **Runtime overrides** — Constructor kwargs (e.g., `api__PORT=9000`)
2. **Environment variables** — `SENTINEL_*`, `API_*`, `DATABASE_*`, etc.
3. **.env file** — `.env.{environment}` or `.env` fallback
4. **Environment-specific defaults** — Class-level defaults in environment classes
5. **Base class defaults** — Defaults in `BaseAppSettings` nested models

## Environment Detection

The environment is determined by checking in order:

1. `SENTINEL_ENV` environment variable
2. `APP_ENV` environment variable
3. Falls back to `development` (default)

Valid environments: `development`, `testing`, `staging`, `production`

## Loading Settings

```python
from app.core.settings import load_settings

# Auto-detect environment
settings = load_settings()

# Override environment
settings = load_settings(environment="production")

# Override specific settings
settings = load_settings(api__PORT=9000)

# Force reload (clears cache)
settings = get_settings(force_reload=True)
```

## Settings Models

### ApplicationSettings (env_prefix: `SENTINEL_`)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `ENV` | `str` | `"development"` | Environment name |
| `DEBUG` | `bool` | `True` | Debug mode |
| `SECRET_KEY` | `str` | `"change-me-..."` | Application secret key |
| `LOG_LEVEL` | `str` | `"INFO"` | Log level |
| `LOG_FORMAT` | `str` | `"json"` | Log format |

### APISettings (env_prefix: `API_`)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `V1_PREFIX` | `str` | `"/api/v1"` | API v1 prefix |
| `HOST` | `str` | `"0.0.0.0"` | API host |
| `PORT` | `int` | `8000` | API port |
| `WORKERS` | `int` | `4` | Worker count |

### DatabaseSettings (env_prefix: `DATABASE_`)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `URL` | `str` | `"postgresql+asyncpg://..."` | Database URL |
| `POOL_SIZE` | `int` | `20` | Connection pool size |
| `MAX_OVERFLOW` | `int` | `10` | Max overflow connections |
| `ECHO` | `bool` | `False` | SQL logging |

### LoggingSettings (env_prefix: `LOGGING_`)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `LEVEL` | `str` | `"INFO"` | Log level |
| `FORMAT` | `str` | `"json"` | Log format |
| `FILE_PATH` | `str` | `""` | Log file path |
| `REDACT_PII` | `bool` | `True` | Redact PII from logs |

### RedisSettings (env_prefix: `REDIS_`)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `URL` | `str` | `"redis://localhost:6379/0"` | Redis URL |
| `PORT` | `int` | `6379` | Redis port |

### CelerySettings (env_prefix: `CELERY_`)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `BROKER_URL` | `str` | `"redis://localhost:6379/1"` | Broker URL |
| `RESULT_BACKEND` | `str` | `"redis://localhost:6379/2"` | Result backend |
| `TASK_SERIALIZER` | `str` | `"json"` | Task serializer |
| `RESULT_SERIALIZER` | `str` | `"json"` | Result serializer |
| `ACCEPT_CONTENT` | `list[str]` | `["json"]` | Accepted content types |
| `TIMEZONE` | `str` | `"UTC"` | Timezone |

### JWTSettings (env_prefix: `JWT_`)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `SECRET_KEY` | `str` | `"dev-jwt-secret-..."` | JWT secret |
| `ALGORITHM` | `str` | `"HS256"` | JWT algorithm |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `int` | `30` | Access token expiry |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `int` | `7` | Refresh token expiry |

## Feature Flags

Feature flags are loaded independently and can be toggled at runtime:

```python
from app.core.settings import get_feature_flags

flags = get_feature_flags()

# Check individual flags
if flags.ENABLE_AI:
    setup_ai_routes()

# Get all enabled features
enabled = flags.get_enabled_features()
```

Available flags:

| Flag | Default | Description |
|------|---------|-------------|
| `ENABLE_AI` | `False` | AI/ML-powered analytics |
| `ENABLE_REPORTS` | `False` | Report generation |
| `ENABLE_PLUGINS` | `False` | Plugin system |
| `ENABLE_TELEMETRY` | `False` | Telemetry collection |
| `ENABLE_MONITORING` | `False` | System monitoring |
| `ENABLE_METRICS` | `False` | Metrics collection |
| `ENABLE_SYSLOG` | `False` | Syslog integration |
| `ENABLE_WEBHOOKS` | `False` | Webhook integrations |
| `ENABLE_THREAT_INTEL` | `False` | Threat intelligence feeds |
| `ENABLE_GEOIP` | `False` | GeoIP lookups |
| `ENABLE_MFA` | `False` | Multi-factor authentication |
| `ENABLE_RATE_LIMITING` | `False` | Rate limiting |
| `ENABLE_AUDIT_LOGGING` | `False` | Audit logging |
| `ENABLE_REAL_TIME_UPDATES` | `False` | Real-time updates |

## Adding New Settings

### 1. Add to the appropriate nested model in `base.py`

```python
class NewSettings(BaseSettings):
    """New feature settings."""
    
    model_config = SettingsConfigDict(
        env_prefix="NEW_FEATURE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )
    
    SOME_VALUE: int = Field(default=100, description="Description here")
```

### 2. Add to BaseAppSettings

```python
class BaseAppSettings(BaseSettings):
    # ... existing fields ...
    new_feature: NewSettings = Field(
        default_factory=NewSettings,
        description="New feature configuration"
    )
```

### 3. Add environment overrides if needed

```python
class ProductionSettings(BaseAppSettings):
    new_feature: NewSettings = Field(
        default_factory=lambda: NewSettings(SOME_VALUE=50),
        description="Production new feature config"
    )
```

## Validation

The system provides reusable validators in `validators.py`:

```python
from app.core.settings.validators import (
    validate_database_url,
    validate_redis_url,
    validate_secret_key,
    validate_jwt_secret,
    validate_cors_origins,
    validate_rate_limit,
    validate_port,
    validate_host,
    validate_url,
    validate_environment,
    validate_log_level,
    validate_log_format,
    validate_db_password,
)
```

## Exception Hierarchy

```
ConfigurationError (base)
├── MissingSettingError     — Required setting not provided
├── InvalidConfigurationError — Setting value fails validation
├── EnvironmentError        — Environment not recognized
├── SecretError             — Secret management issues
└── ConfigurationFileError  — .env file issues
```

## Secret Manager Integration

The loader module includes extension points for external secret managers:

- `load_from_vault()` — HashiCorp Vault
- `load_from_aws_secrets()` — AWS Secrets Manager
- `load_from_azure_keyvault()` — Azure Key Vault
- `load_from_gcp_secrets()` — GCP Secret Manager
- `load_from_docker_secrets()` — Docker Secrets

These are designed as extension points only and raise `NotImplementedError`. When integrating:

1. Install the appropriate client library
2. Implement the function body
3. Integrate with `load_settings()` to inject secrets before validation

## Best Practices

1. **Always use `get_settings()` in application code** — Don't instantiate settings directly
2. **Never commit secrets** — Use environment variables or secret managers
3. **Validate early** — Settings are validated on load, catching errors at startup
4. **Use typed access** — `settings.api.PORT` is type-safe, not `os.getenv("API_PORT")`
5. **Override via environment variables** — Follow the `SENTINEL_*`, `API_*`, `DATABASE_*` prefixes
6. **Use feature flags for toggles** — Not environment-specific settings
7. **Test with `TestingSettings`** — Use the testing environment for unit tests
8. **Check production settings** — Production enforces security validations

## Environment Variables Reference

### Application (prefix: `SENTINEL_`)
| Variable | Default | Description |
|----------|---------|-------------|
| `SENTINEL_ENV` | `development` | Environment name |
| `SENTINEL_DEBUG` | `true` | Debug mode |
| `SENTINEL_SECRET_KEY` | `change-me-...` | App secret |
| `SENTINEL_LOG_LEVEL` | `INFO` | Log level |
| `SENTINEL_LOG_FORMAT` | `json` | Log format |

### API (prefix: `API_`)
| Variable | Default | Description |
|----------|---------|-------------|
| `API_V1_PREFIX` | `/api/v1` | API v1 prefix |
| `API_HOST` | `0.0.0.0` | API host |
| `API_PORT` | `8000` | API port |
| `API_WORKERS` | `4` | Worker count |

### Database (prefix: `DATABASE_`)
| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | `postgresql+asyncpg://...` | Database URL |
| `DATABASE_POOL_SIZE` | `20` | Connection pool size |
| `DATABASE_MAX_OVERFLOW` | `10` | Max overflow |
| `DATABASE_ECHO` | `false` | SQL logging |

### Logging (prefix: `LOGGING_`)
| Variable | Default | Description |
|----------|---------|-------------|
| `LOGGING_LEVEL` | `INFO` | Log level |
| `LOGGING_FORMAT` | `json` | Log format |
| `LOGGING_FILE_PATH` | (empty) | Log file path |
| `LOGGING_REDACT_PII` | `true` | Redact PII |

### Redis (prefix: `REDIS_`)
| Variable | Default | Description |
|----------|---------|-------------|
| `REDIS_URL` | `redis://localhost:6379/0` | Redis URL |
| `REDIS_PORT` | `6379` | Redis port |

### Celery (prefix: `CELERY_`)
| Variable | Default | Description |
|----------|---------|-------------|
| `CELERY_BROKER_URL` | `redis://localhost:6379/1` | Broker URL |
| `CELERY_RESULT_BACKEND` | `redis://localhost:6379/2` | Result backend |
| `CELERY_TASK_SERIALIZER` | `json` | Task serializer |
| `CELERY_RESULT_SERIALIZER` | `json` | Result serializer |
| `CELERY_TIMEZONE` | `UTC` | Timezone |

### JWT (prefix: `JWT_`)
| Variable | Default | Description |
|----------|---------|-------------|
| `JWT_SECRET_KEY` | `dev-jwt-secret-...` | JWT secret |
| `JWT_ALGORITHM` | `HS256` | JWT algorithm |
| `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` | `30` | Access token expiry |
| `JWT_REFRESH_TOKEN_EXPIRE_DAYS` | `7` | Refresh token expiry |

### Feature Flags (prefix: `FEATURE_` or `ENABLE_`)
| Variable | Default | Description |
|----------|---------|-------------|
| `ENABLE_AI` | `false` | AI features |
| `ENABLE_REPORTS` | `false` | Reports |
| `ENABLE_PLUGINS` | `false` | Plugins |
| `ENABLE_TELEMETRY` | `false` | Telemetry |
| `ENABLE_MONITORING` | `false` | Monitoring |
| `ENABLE_METRICS` | `false` | Metrics |
| `ENABLE_SYSLOG` | `false` | Syslog |
| `ENABLE_WEBHOOKS` | `false` | Webhooks |
| `ENABLE_THREAT_INTEL` | `false` | Threat intel |
| `ENABLE_GEOIP` | `false` | GeoIP |
| `ENABLE_MFA` | `false` | MFA |
| `ENABLE_RATE_LIMITING` | `false` | Rate limiting |
| `ENABLE_AUDIT_LOGGING` | `false` | Audit logging |
| `ENABLE_REAL_TIME_UPDATES` | `false` | Real-time updates |
