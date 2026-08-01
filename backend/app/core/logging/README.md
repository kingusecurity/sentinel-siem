# Sentinel SIEM Enterprise Logging & Observability

## Overview

Production-grade logging framework providing structured logging, contextual logging, request correlation, audit logging, security logging, performance logging, and future telemetry integration.

## Architecture

```
backend/app/core/logging/
├── __init__.py          # Public API and exports
├── configuration.py     # Logging configuration management
├── constants.py         # Custom log levels, context keys, defaults
├── context.py           # ContextVar-based context propagation
├── exceptions.py        # Logging-specific exception hierarchy
├── factory.py           # Dependency-injection-friendly logger factory
├── filters.py           # Log filtering (level, module, sampling)
├── formatters.py        # Output formatting (JSON, console, compact)
├── handlers.py          # Output destinations (console, file, rotating)
├── middleware.py         # FastAPI middleware (design only)
├── performance.py       # Performance timing and metrics
├── redaction.py         # Automatic PII/sensitive data redaction
├── audit.py             # Compliance audit event logging
├── security.py          # Security event logging
└── README.md            # This file
```

## Quick Start

```python
from app.core.logging import configure, get_logger

# Configure logging at application startup
configure(log_level="INFO", log_format="json")

# Get a logger
logger = get_logger(__name__)

# Log with context
logger.info("user_login", user_id="user-123", source_ip="10.0.0.1")
```

## Log Levels

| Level | Value | Description |
|-------|-------|-------------|
| `DEBUG` | 10 | Detailed debugging information |
| `INFO` | 20 | General operational events |
| `AUDIT` | 25 | Compliance-relevant events (always emitted) |
| `WARNING` | 30 | Unexpected but recoverable conditions |
| `SECURITY` | 35 | Security-relevant events (always emitted) |
| `ERROR` | 40 | Operation failures |
| `CRITICAL` | 50 | System-level failures |

**AUDIT** and **SECURITY** levels are always emitted regardless of log level filtering.

## Context Propagation

Context is managed via Python's `contextvars` and automatically propagates across async boundaries.

```python
from app.core.logging import new_request_context, bind_context, get_context

# Start a new request context (generates correlation ID)
ctx = new_request_context()

# Bind additional context
bind_context(user_id="user-123", tenant_id="tenant-456")

# Retrieve context anywhere in the call stack
ctx = get_context()
print(ctx.correlation_id)
print(ctx.user_id)
```

### Context Keys

| Key | Type | Description |
|-----|------|-------------|
| `correlation_id` | `str` | Request correlation across services |
| `request_id` | `str` | Unique request identifier |
| `session_id` | `str \| None` | User session identifier |
| `trace_id` | `str \| None` | Distributed tracing trace ID |
| `span_id` | `str \| None` | Distributed tracing span ID |
| `environment` | `str \| None` | Deployment environment |
| `service_name` | `str` | Service identifier |
| `service_version` | `str` | Service version |
| `build_id` | `str \| None` | CI/CD build identifier |
| `user_id` | `str \| None` | Authenticated user ID |
| `user_email` | `str \| None` | Authenticated user email |
| `tenant_id` | `str \| None` | Multi-tenant identifier |
| `assessment_id` | `str \| None` | Assessment context ID |
| `scanner_id` | `str \| None` | Scanner context ID |
| `plugin_id` | `str \| None` | Plugin context ID |
| `alert_id` | `str \| None` | Alert context ID |

## Audit Logging

Audit logging captures compliance-relevant events. Always emitted.

```python
from app.core.logging import get_audit_logger, AuditEvent, AuditOutcome

audit = get_audit_logger()

# Convenience methods
audit.user_login(user_id="user-123", source_ip="10.0.0.1")
audit.user_logout(user_id="user-123")
audit.permission_change(user_id="user-123", permission="admin.grant")
audit.configuration_change(resource="settings/api", changed_by="admin")
audit.data_access(resource="user/123", actor="admin", access_type="read")
audit.assessment_created(assessment_id="asc-456", created_by="user-123")
audit.assessment_deleted(assessment_id="asc-456", deleted_by="admin")
audit.report_exported(report_id="rpt-789", exported_by="user-123")
audit.plugin_installed(plugin_id="plg-012", installed_by="admin", version="1.0.0")

# Or log a custom event
audit.log_event(AuditEvent(
    action="custom.action",
    resource="resource/123",
    outcome=AuditOutcome.SUCCESS,
    actor="user@example.com",
    severity=AuditSeverity.HIGH,
    details={"key": "value"},
))
```

### Audit Event Schema

```python
@dataclass(frozen=True)
class AuditEvent:
    action: str                    # e.g., "user.login"
    resource: str                  # e.g., "user/123"
    outcome: AuditOutcome          # success, failure, denied, error
    actor: str                     # Who performed the action
    severity: AuditSeverity        # low, medium, high, critical
    timestamp: str                 # ISO 8601
    details: dict[str, Any]        # Additional data
    source_ip: str | None
    user_agent: str | None
    correlation_id: str | None
    request_id: str | None
```

## Security Logging

Security logging captures security-relevant events. Always emitted.

```python
from app.core.logging import get_security_logger, SecurityEvent, SecuritySeverity

security = get_security_logger()

# Convenience methods
security.auth_failure(source_ip="192.168.1.100", username="admin")
security.auth_success(source_ip="10.0.0.1", user_id="user-123")
security.auth_lockout(source_ip="10.0.0.1", username="admin")
security.mfa_failure(source_ip="10.0.0.1", user_id="user-123")
security.token_invalid(source_ip="10.0.0.1", token_type="access")
security.rate_limit_exceeded(source_ip="10.0.0.1", endpoint="/api/v1/search")
security.suspicious_request(source_ip="10.0.0.1", path="/admin", reason="unusual_access")
security.brute_force_attempt(source_ip="10.0.0.1", username="admin", attempt_count=10)
security.authz_failure(source_ip="10.0.0.1", user_id="user-123", resource="/admin", permission="admin.access")
security.config_violation(source_ip="10.0.0.1", setting="DEBUG", expected="false", actual="true")
security.unauthorized_access(source_ip="10.0.0.1", resource="/admin/users")
security.system_tampering(source_ip="10.0.0.1", component="auth_middleware")

# Or log a custom event
security.log_event(SecurityEvent(
    event_type="custom.security_event",
    severity=SecuritySeverity.HIGH,
    source_ip="10.0.0.1",
    details={"key": "value"},
))
```

## Performance Logging

Performance logging tracks operation timing and resource usage.

```python
from app.core.logging import get_performance_logger

perf = get_performance_logger()

# Context manager for timing
with perf.timer("database_query") as timer:
    result = await db.execute(query)
# Timer automatically logs duration

# Decorator for timing
@perf.timed("api_endpoint")
async def handler():
    ...

# Manual timing
timer = perf.start_timer("slow_operation")
await do_work()
timer.stop()

# Log a metric
perf.log_metric(name="queue_depth", value=42, unit="count")
perf.log_metric(name="response_size", value=1024, unit="bytes")

# Log memory usage
perf.log_memory_usage(operation="after_batch_process")
```

## Redaction

Automatic redaction of sensitive data in log output.

```python
from app.core.logging import RedactionEngine, RedactionConfig

# Default redaction (passwords, JWTs, API keys, secrets, tokens)
engine = RedactionEngine()
result = engine.redact_string("password=secret123")
# Returns: "[REDACTED]"

# Custom configuration
config = RedactionConfig(
    redact_passwords=True,
    redact_jwts=True,
    redact_api_keys=True,
    redact_secrets=True,
    redact_tokens=True,
    redact_credit_cards=False,  # Opt-in
    redact_emails=True,         # Opt-in
    redact_ip_addresses=False,  # Opt-in
)
engine = RedactionEngine(config)

# Redact a dictionary
result = engine.redact_dict({
    "password": "hunter2",
    "api_key": "sk-1234567890abcdef",
    "message": "Login successful",
})
# {"password": "[REDACTED]", "api_key": "[REDACTED]", "message": "Login successful"}

# Add custom patterns
import re
engine.add_pattern("custom", re.compile(r"CUSTOM-\d+"))
```

### Redactable Data Types

| Category | Patterns |
|----------|----------|
| Passwords | `password=...`, `password: "..."` |
| JWTs | `eyJ...` |
| API Keys | `api_key=...`, `sk-...`, `pk_...`, `ghp_...`, `glpat-...` |
| Secrets | `secret=...`, `secret_key=...` |
| Tokens | `access_token=...`, `bearer ...` |
| Credit Cards | `1234 5678 9012 3456` (opt-in) |
| Emails | `user@example.com` (opt-in) |
| IP Addresses | `192.168.1.1` (opt-in) |

## Formatters

| Formatter | Description |
|-----------|-------------|
| `json` | Machine-parseable JSON (production) |
| `console` | Human-readable, colorized (development) |
| `compact` | Single-line, space-efficient |

```python
from app.core.logging import FormatterFactory

factory = FormatterFactory()
print(factory.available)  # ['compact', 'console', 'json', 'structlog_json']

formatter = factory.create("console")
```

## Handlers

| Handler | Description |
|---------|-------------|
| `console` | stderr/stdout output |
| `file` | Simple file output |
| `rotating_file` | Size-based log rotation |
| `timed_rotating_file` | Time-based log rotation |
| `json_line` | One JSON object per line (NDJSON) |

```python
from app.core.logging import HandlerFactory

factory = HandlerFactory()
print(factory.available)  # ['console', 'file', 'json_line', 'rotating_file', 'timed_rotating_file']

handler = factory.create("rotating_file", filename="logs/sentinel.log")
```

## Filters

| Filter | Description |
|--------|-------------|
| `LevelFilter` | Filter by minimum log level |
| `ModuleFilter` | Filter by logger name (include/exclude) |
| `SamplingFilter` | Random sampling of log records |
| `SensitiveFieldFilter` | Block records with sensitive values |
| `ContextFilter` | Filter by context values |

```python
from app.core.logging import LevelFilter, ModuleFilter, compose_filters

# Single filter
f = LevelFilter(min_level="WARNING")

# Compose multiple filters (AND logic)
f = compose_filters(
    LevelFilter(min_level="INFO"),
    ModuleFilter(exclude=["uvicorn", "httpcore"]),
)
```

## Configuration

```python
from app.core.logging import configure, LoggingConfiguration

# Simple configuration
configure(
    log_level="INFO",
    log_format="json",
    log_file_path="/var/log/sentinel.log",
    redact_pii=True,
    environment="production",
)

# Or use the configuration object directly
config = LoggingConfiguration(
    log_level="DEBUG",
    log_format="console",
    redact_pii=True,
    service_name="sentinel-siem",
    service_version="0.1.0",
    environment="development",
)
config.apply()
```

### Configuration Options

| Option | Default | Description |
|--------|---------|-------------|
| `log_level` | `INFO` | Minimum log level |
| `log_format` | `json` | Output format |
| `log_file_path` | `None` | File path for log output |
| `log_max_bytes` | `50MB` | Max file size before rotation |
| `log_backup_count` | `10` | Number of backup files |
| `redact_pii` | `True` | Enable PII redaction |
| `redact_emails` | `False` | Redact email addresses |
| `redact_ip_addresses` | `False` | Redact IP addresses |
| `service_name` | `sentinel-siem` | Service identifier |
| `service_version` | `0.1.0` | Service version |
| `environment` | `development` | Deployment environment |

## Exception Hierarchy

```
LoggingError (base)
├── HandlerError        — Handler failures
├── FormatterError      — Formatter failures
├── RedactionError      — Redaction engine failures
├── ContextError        — Context propagation failures
├── ConfigurationError  — Configuration validation failures
├── AuditError          — Audit logging failures (critical)
└── SecurityLoggingError — Security logging failures (critical)
```

## Adding New Loggers

### 1. Create a specialized logger

```python
from app.core.logging.audit import AuditLogger, AuditEvent, AuditOutcome

class CustomAuditLogger(AuditLogger):
    def custom_event(self, resource: str, actor: str, **details):
        self.log_event(AuditEvent(
            action="custom.event",
            resource=resource,
            outcome=AuditOutcome.SUCCESS,
            actor=actor,
            details=details,
        ))
```

### 2. Register with the factory

```python
from app.core.logging import HandlerFactory

class MyHandler(BaseHandler):
    def emit(self, record):
        # Custom handler logic
        pass

factory = HandlerFactory()
factory.register("my_handler", MyHandler)
```

### 3. Use in application code

```python
from app.core.logging import get_logger

logger = get_logger(__name__)
logger.info("custom_event", custom_field="value")
```

## Best Practices

1. **Always use structured logging** — Pass context as keyword arguments
   ```python
   logger.info("user_login", user_id="123", source_ip="10.0.0.1")
   # NOT: logger.info(f"User {user_id} logged in from {ip}")
   ```

2. **Use the factory for loggers** — Don't instantiate loggers directly
   ```python
   logger = get_logger(__name__)
   # NOT: logger = logging.getLogger(__name__)
   ```

3. **Configure at application startup** — Call `configure()` once
   ```python
   from app.core.logging import configure
   configure(log_level="INFO", log_format="json")
   ```

4. **Use audit logging for compliance** — Always emit audit events
   ```python
   audit = get_audit_logger()
   audit.user_login(user_id="123")
   ```

5. **Use security logging for threats** — Always emit security events
   ```python
   security = get_security_logger()
   security.auth_failure(source_ip="10.0.0.1")
   ```

6. **Use performance logging for timing** — Track operation duration
   ```python
   with perf.timer("db_query"):
       await db.execute(query)
   ```

7. **Never log sensitive data** — Use redaction or omit
   ```python
   logger.info("login", user_id="123")
   # NOT: logger.info("login", user_id="123", password="secret")
   ```

8. **Use context propagation** — Bind context at request boundaries
   ```python
   new_request_context(correlation_id="abc-123")
   bind_context(user_id="user-123")
   ```

9. **Test with `reset_logging()`** — Reset between tests
   ```python
   from app.core.logging import reset_logging

   def teardown_function():
       reset_logging()
   ```

10. **Check production settings** — Production enforces security validations
