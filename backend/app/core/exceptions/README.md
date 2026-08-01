# Sentinel SIEM Enterprise Exception Handling

## Overview

Production-grade exception handling framework providing structured error management, RFC 7807 Problem Details, error catalogs, exception mapping, serialization, and recovery strategies.

## Architecture

```
backend/app/core/exceptions/
├── __init__.py          # Public API and exports
├── base.py              # Enterprise base exception (SentinelException)
├── constants.py         # Error severity, category, and log level constants
├── codes.py             # Structured error code system (CFG-001, AUTH-001, etc.)
├── catalog.py           # Centralized error catalog with metadata
├── domain.py            # Domain exceptions (entity not found, business rules)
├── application.py       # Application exceptions (service unavailable, timeout)
├── infrastructure.py    # Infrastructure exceptions (database, network, file)
├── validation.py        # Validation exceptions (field errors, compound)
├── configuration.py     # Configuration exceptions (missing, invalid, parse)
├── security.py          # Security exceptions (auth, authorization, suspicious)
├── plugin.py            # Plugin exceptions (not found, load, execution)
├── queue.py             # Queue exceptions (connection, publish, consume)
├── ai.py                # AI provider exceptions (unavailable, rate limit)
├── api.py               # API exceptions (not found, rate limit, payload)
├── mapper.py            # Exception mapper (Python → enterprise exceptions)
├── translator.py        # Message translators (technical → user-friendly)
├── serializer.py        # Exception serialization (JSON, dict, log)
├── problem_details.py   # RFC 7807 Problem Details models
├── handlers.py          # Recovery strategies (retry, circuit breaker, fallback)
├── middleware.py         # Middleware interfaces (future FastAPI integration)
├── context.py           # Error context management and propagation
└── README.md            # This file
```

## Quick Start

```python
from app.core.exceptions import SentinelException, ErrorContext

# Raise an enterprise exception
raise SentinelException(
    message="Something went wrong",
    error_code="APP-001",
    user_message="Please try again.",
    severity="high",
    category="application",
)
```

## Exception Hierarchy

```
SentinelException (base)
├── DomainException
│   ├── EntityNotFoundError
│   ├── EntityAlreadyExistsError
│   ├── InvalidEntityStateError
│   ├── BusinessRuleViolationError
│   ├── AssessmentNotFoundError
│   ├── AssessmentExecutionError
│   ├── ReportGenerationError
│   └── ReportNotFoundError
├── ApplicationException
│   ├── ServiceUnavailableError
│   ├── ServiceTimeoutError
│   ├── OperationFailedError
│   ├── DependencyError
│   ├── ConcurrencyError
│   ├── RateLimitExceededError
│   └── ExternalServiceError
├── InfrastructureException
│   ├── DatabaseException
│   │   ├── DatabaseConnectionError
│   │   ├── DatabaseQueryError
│   │   ├── DatabaseConstraintError
│   │   └── DatabaseTimeoutError
│   ├── NetworkException
│   │   ├── ConnectionError
│   │   ├── NetworkTimeoutError
│   │   ├── DNSError
│   │   └── SSLError
│   ├── FileSystemException
│   │   ├── FileNotFoundError
│   │   └── FileAccessError
│   ├── CacheException
│   │   ├── CacheConnectionError
│   │   └── CacheOperationError
│   └── SerializationException
├── ValidationException
│   ├── FieldRequiredError
│   ├── FieldFormatError
│   ├── FieldRangeError
│   ├── FieldLengthError
│   ├── FieldDuplicateError
│   ├── FieldEnumError
│   ├── FieldReferenceError
│   └── CompoundValidationError
├── ConfigurationException
│   ├── ConfigurationFileNotFoundError
│   ├── ConfigurationValueError
│   ├── ConfigurationMissingError
│   ├── ConfigurationParseError
│   └── EnvironmentConfigurationError
├── SecurityException
│   ├── AuthenticationException
│   │   ├── AuthenticationRequiredError
│   │   ├── InvalidCredentialsError
│   │   ├── TokenExpiredError
│   │   ├── TokenInvalidError
│   │   ├── AccountLockedError
│   │   ├── MFARequiredError
│   │   ├── MFAInvalidError
│   │   └── TokenRevokedError
│   ├── AuthorizationException
│   │   ├── PermissionDeniedError
│   │   └── RoleInsufficientError
│   └── SuspiciousActivityError
├── PluginException
│   ├── PluginNotFoundError
│   ├── PluginLoadError
│   ├── PluginInitializationError
│   ├── PluginDependencyError
│   ├── PluginVersionError
│   └── PluginExecutionError
├── QueueException
│   ├── QueueConnectionError
│   ├── QueuePublishError
│   ├── QueueConsumeError
│   ├── QueueFullError
│   └── MessageSerializationError
├── AIException
│   ├── AIProviderUnavailableError
│   ├── AIRateLimitError
│   ├── AIInvalidRequestError
│   ├── AIProcessingError
│   ├── AIModelNotFoundError
│   └── AIQuotaExceededError
└── APIException
    ├── ResourceNotFoundError
    ├── MethodNotAllowedError
    ├── RateLimitError
    ├── PayloadTooLargeError
    ├── UnsupportedMediaTypeError
    └── InternalAPIError
```

## Error Codes

Error codes follow the format `PREFIX-NNN` where PREFIX is a category abbreviation and NNN is a sequential number.

### Code Categories

| Prefix | Category | Examples |
|--------|----------|----------|
| `CFG` | Configuration | CFG-001 to CFG-005 |
| `AUTH` | Authentication | AUTH-001 to AUTH-007 |
| `DB` | Database | DB-001 to DB-005 |
| `NET` | Network | NET-001 to NET-004 |
| `AI` | AI Provider | AI-001 to AI-006 |
| `PLUG` | Plugin | PLUG-001 to PLUG-006 |
| `QUEUE` | Queue | QUEUE-001 to QUEUE-005 |
| `VAL` | Validation | VAL-001 to VAL-008 |
| `API` | API | API-001 to API-006 |
| `SEC` | Security | SEC-001 to SEC-004 |
| `DOM` | Domain | DOM-001 to DOM-004 |

### Looking Up Codes

```python
from app.core.exceptions import get_error_code, get_all_codes

# Get a specific code
code = get_error_code("CFG-001")
print(code.title)  # "Configuration file not found"
print(code.severity)  # "high"

# Get all codes
all_codes = get_all_codes()
print(f"Total codes: {len(all_codes)}")
```

## Error Catalog

The centralized catalog provides metadata for every error code.

```python
from app.core.exceptions import get_error_definition, get_all_definitions

# Get a definition
defn = get_error_definition("AUTH-001")
print(defn.title)  # "Authentication required"
print(defn.description)  # "The request requires authentication."
print(defn.recommended_action)  # "Provide valid authentication credentials."
print(defn.user_message)  # "Please log in to continue."

# Get all definitions
definitions = get_all_definitions()
print(f"Total definitions: {len(definitions)}")
```

## Exception Properties

Every `SentinelException` provides:

| Property | Type | Description |
|----------|------|-------------|
| `error_code` | `str \| None` | Structured error code |
| `message` | `str` | Technical message (for developers) |
| `user_message` | `str` | User-friendly message (for UI) |
| `technical_details` | `str \| None` | Detailed technical info |
| `severity` | `str` | Error severity (low, medium, high, critical) |
| `category` | `str` | Error category |
| `timestamp` | `datetime` | When the error occurred |
| `context` | `ErrorContext` | Request/operation context |
| `cause` | `Exception \| None` | Original exception |
| `retryable` | `bool` | Whether the operation is retryable |
| `http_status` | `int` | Default HTTP status code |
| `log_level` | `str` | Recommended logging level |
| `metadata` | `dict` | Additional metadata |
| `correlation_id` | `str` | Correlation ID from context |

## Error Context

```python
from app.core.exceptions import ErrorContext, ErrorContextBuilder

# Create a context
ctx = ErrorContext(
    correlation_id="req-123",
    user_id="user-456",
    tenant_id="tenant-789",
    operation="create_assessment",
    resource="assessment/asc-012",
)

# Or use the builder
ctx = (
    ErrorContextBuilder()
    .with_correlation_id("req-123")
    .with_user_id("user-456")
    .with_operation("create_assessment")
    .build()
)

# Use with exceptions
exc = EntityNotFoundError("User", "user-123", context=ctx)
```

## Exception Mapping

Map standard Python exceptions to enterprise exceptions.

```python
from app.core.exceptions import ExceptionMapper, map_exception

# Using the mapper
mapper = ExceptionMapper()
enterprise_exc = mapper.map_exception(ValueError("invalid input"))
print(type(enterprise_exc).__name__)  # "FieldFormatError"

# Using the convenience function
exc = map_exception(TimeoutError("timed out"))
print(type(exc).__name__)  # "ServiceTimeoutError"

# Register custom mappers
from app.core.exceptions import SentinelException, ErrorContext

def my_mapper(exc: Exception, ctx: ErrorContext | None) -> SentinelException | None:
    if isinstance(exc, MyCustomError):
        return MyEnterpriseException(str(exc), context=ctx)
    return None

mapper.register(MyCustomError, my_mapper)
```

### Default Mappings

| Python Exception | Enterprise Exception |
|------------------|---------------------|
| `ValueError` | `FieldFormatError` or `ConfigurationValueError` |
| `TypeError` | `ValidationException` |
| `TimeoutError` | `ServiceTimeoutError` |
| `ConnectionError` | `ConnectionError` |
| `PermissionError` | `FileAccessError` |
| `FileNotFoundError` | `FileNotFoundError` |
| `json.JSONDecodeError` | `SerializationException` |

## Serialization

```python
from app.core.exceptions import ExceptionSerializer, serialize_exception

serializer = ExceptionSerializer()

# To dictionary
data = serializer.to_dict(exc)

# To JSON
json_str = serializer.to_json(exc)

# To log-friendly format
log_data = serializer.to_log_dict(exc)

# To compact format
compact = serializer.to_compact_dict(exc)

# To API response format
api_response = serializer.to_api_response(exc)

# Convenience function
data = serialize_exception(exc, format="json")
```

## RFC 7807 Problem Details

```python
from app.core.exceptions import (
    ProblemDetails,
    ValidationProblemDetails,
    ErrorResponse,
    create_problem_response,
)

# Create ProblemDetails from exception
problem = ProblemDetails.from_exception(exc)
print(problem.to_dict())

# Create complete response
response = ErrorResponse.from_exception(exc)
print(response.to_dict())

# Factory function
response_dict = create_problem_response(exc)
```

### Problem Details Schema

```json
{
    "type": "/errors/auth/001",
    "title": "Authentication required",
    "status": 401,
    "detail": "The request requires authentication.",
    "instance": "correlation-id-here",
    "severity": "medium",
    "category": "authentication",
    "retryable": false,
    "correlation_id": "req-123"
}
```

## Message Translation

```python
from app.core.exceptions import MessageTranslator, get_translator

# Get the translator
translator = get_translator()

# Translate an exception
user_msg = translator.translate(exc)

# Translate field errors
field_msgs = translator.translate_field_errors(exc)

# Developer translator (technical messages)
from app.core.exceptions import get_developer_translator
dev_translator = get_developer_translator()
dev_msg = dev_translator.translate(exc)

# User translator (friendly messages)
from app.core.exceptions import get_user_translator
user_translator = get_user_translator()
user_msg = user_translator.translate(exc)
```

## Recovery Strategies

```python
from app.core.exceptions import RecoveryChain, RetryStrategy

# Create a recovery chain
chain = RecoveryChain()
chain.add(RetryStrategy())

# Attempt recovery
if chain.can_recover(exc):
    result = chain.recover(exc)
```

### Extension Points

| Strategy | Description |
|----------|-------------|
| `RetryStrategy` | Retry with exponential backoff |
| `CircuitBreakerStrategy` | Circuit breaker pattern |
| `FallbackStrategy` | Fallback responses |
| `DeadLetterQueueStrategy` | Dead letter queue integration |

## Context Management

```python
from app.core.exceptions import (
    get_error_context,
    set_error_context,
    bind_error_context,
    clear_error_context,
)

# Get current context
ctx = get_error_context()

# Bind values to context
bind_error_context(user_id="user-123", operation="test")

# Clear context
clear_error_context()
```

## Exception Properties

### Severity Levels

| Level | Description |
|-------|-------------|
| `low` | Informational, no immediate action needed |
| `medium` | Degraded functionality, investigation needed |
| `high` | Significant impact, immediate attention needed |
| `critical` | System-wide impact, emergency response |

### Categories

| Category | Description |
|----------|-------------|
| `domain` | Business rule violations |
| `application` | Application-level failures |
| `infrastructure` | Technical infrastructure failures |
| `validation` | Input validation errors |
| `configuration` | Configuration errors |
| `security` | Security-related errors |
| `plugin` | Plugin system errors |
| `queue` | Message queue errors |
| `ai` | AI provider errors |
| `api` | API-specific errors |

## Adding New Exceptions

### 1. Define the exception class

```python
from app.core.exceptions.base import ErrorContext, SentinelException
from app.core.exceptions.constants import Category, Severity

class MyCustomException(SentinelException):
    def __init__(
        self,
        message: str,
        *,
        my_field: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._my_field = my_field
        super().__init__(
            message,
            error_code="CUSTOM-001",
            user_message="Something went wrong.",
            severity=Severity.MEDIUM,
            category=Category.APPLICATION,
            context=context,
            **kwargs,
        )

    @property
    def my_field(self) -> str | None:
        return self._my_field
```

### 2. Add to the appropriate module

Place the exception in the relevant domain file (domain.py, application.py, etc.).

### 3. Register with the mapper (if needed)

```python
from app.core.exceptions.mapper import get_exception_mapper

mapper = get_exception_mapper()
mapper.register(MyExternalError, my_mapper_func)
```

### 4. Add to the catalog

```python
from app.core.exceptions.catalog import ErrorDefinition

# Add to the catalog
```

## Best Practices

1. **Always inherit from SentinelException** — Never raise raw Python exceptions
2. **Always provide an error code** — Use the structured code system
3. **Always provide a user_message** — For UI display
4. **Include context** — Correlation IDs, user IDs, etc.
5. **Set severity appropriately** — Drives alerting and escalation
6. **Set retryable correctly** — Guides recovery strategies
7. **Preserve the cause chain** — Use `cause=` parameter
8. **Never expose internals** — Use user_message, not message
9. **Use the mapper** — For external exceptions
10. **Use the catalog** — For consistent error definitions

## Examples

### Domain Exception

```python
from app.core.exceptions import EntityNotFoundError

try:
    user = await get_user(user_id)
except EntityNotFoundError as e:
    print(e.user_message)  # "The user was not found."
    print(e.http_status)    # 404
```

### Validation Exception

```python
from app.core.exceptions import CompoundValidationError, FieldError

errors = [
    FieldError(field="email", message="Invalid format", code="invalid_format"),
    FieldError(field="password", message="Too short", code="too_short"),
]

try:
    validate_user(data)
except CompoundValidationError as e:
    print(e.error_count)  # 2
    for error in e.errors:
        print(f"{error.field}: {error.message}")
```

### Security Exception

```python
from app.core.exceptions import AuthenticationRequiredError, ErrorContext

ctx = ErrorContext(correlation_id="req-123", source_ip="10.0.0.1")

try:
    authenticate(request)
except AuthenticationRequiredError as e:
    print(e.user_message)  # "Please log in to continue."
    print(e.severity)      # "medium"
```
