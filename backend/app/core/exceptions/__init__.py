"""Sentinel SIEM Enterprise Exception Handling.

Production-grade exception handling framework providing structured
error management, RFC 7807 Problem Details, error catalogs,
exception mapping, serialization, and recovery strategies.

Quick Start:
    from app.core.exceptions import (
        SentinelException,
        ErrorContext,
        get_exception_mapper,
    )

    # Raise an enterprise exception
    raise SentinelException(
        message="Something went wrong",
        error_code="APP-001",
        user_message="Please try again.",
    )

    # Map a standard exception
    mapper = get_exception_mapper()
    enterprise_exc = mapper.map_exception(ValueError("invalid"))

    # Serialize to dict
    data = enterprise_exc.to_dict()

Architecture:
    The exception system is organized into:

    - constants.py: Error severity, category, and log level constants
    - codes.py: Structured error code system (CFG-001, AUTH-001, etc.)
    - base.py: Enterprise base exception (SentinelException)
    - domain.py: Domain exceptions (entity not found, business rule violations)
    - application.py: Application exceptions (service unavailable, timeout)
    - infrastructure.py: Infrastructure exceptions (database, network, file)
    - validation.py: Validation exceptions (field errors, compound validation)
    - configuration.py: Configuration exceptions (missing, invalid, parse)
    - security.py: Security exceptions (auth, authorization, suspicious)
    - plugin.py: Plugin exceptions (not found, load, execution)
    - queue.py: Queue exceptions (connection, publish, consume)
    - ai.py: AI provider exceptions (unavailable, rate limit, quota)
    - api.py: API exceptions (not found, rate limit, payload)
    - catalog.py: Centralized error catalog with metadata
    - mapper.py: Exception mapper (Python → enterprise exceptions)
    - translator.py: Message translators (technical → user-friendly)
    - serializer.py: Exception serialization (JSON, dict, log)
    - problem_details.py: RFC 7807 Problem Details models
    - handlers.py: Recovery strategies (retry, circuit breaker, fallback)
    - middleware.py: Middleware interfaces (future FastAPI integration)
    - context.py: Error context management and propagation
"""

from __future__ import annotations

# ── Base ──────────────────────────────────────────────────
from app.core.exceptions.base import ErrorContext, SentinelException

# ── Constants ─────────────────────────────────────────────
from app.core.exceptions.constants import (
    Category,
    CodePrefix,
    HttpStatus,
    RetryPolicy,
    Severity,
)

# ── Error Codes ───────────────────────────────────────────
from app.core.exceptions.codes import (
    AIErrors,
    APIErrors,
    AuthErrors,
    ConfigErrors,
    DatabaseErrors,
    ErrorCode,
    NetworkErrors,
    PluginErrors,
    QueueErrors,
    ReportingErrors,
    SecurityErrors,
    ValidationErrors,
    AssessmentErrors,
    get_all_codes,
    get_error_code,
)

# ── Domain Exceptions ─────────────────────────────────────
from app.core.exceptions.domain import (
    AssessmentExecutionError,
    AssessmentNotFoundError,
    BusinessRuleViolationError,
    DomainException,
    EntityAlreadyExistsError,
    EntityNotFoundError,
    InvalidEntityStateError,
    ReportGenerationError,
    ReportNotFoundError,
)

# ── Application Exceptions ────────────────────────────────
from app.core.exceptions.application import (
    ApplicationException,
    ConcurrencyError,
    DependencyError,
    ExternalServiceError,
    OperationFailedError,
    RateLimitExceededError,
    ServiceTimeoutError,
    ServiceUnavailableError,
)

# ── Infrastructure Exceptions ─────────────────────────────
from app.core.exceptions.infrastructure import (
    CacheConnectionError,
    CacheException,
    CacheOperationError,
    ConnectionError,
    DatabaseConnectionError,
    DatabaseConstraintError,
    DatabaseException,
    DatabaseQueryError,
    DatabaseTimeoutError,
    DNSError,
    FileAccessError,
    FileNotFoundError,
    FileSystemException,
    InfrastructureException,
    NetworkException,
    NetworkTimeoutError,
    SerializationException,
    SSLError,
)

# ── Validation Exceptions ─────────────────────────────────
from app.core.exceptions.validation import (
    CompoundValidationError,
    FieldDuplicateError,
    FieldEnumError,
    FieldError,
    FieldFormatError,
    FieldLengthError,
    FieldRangeError,
    FieldReferenceError,
    FieldRequiredError,
    ValidationException,
)

# ── Configuration Exceptions ──────────────────────────────
from app.core.exceptions.configuration import (
    ConfigurationException,
    ConfigurationFileNotFoundError,
    ConfigurationMissingError,
    ConfigurationParseError,
    ConfigurationValueError,
    EnvironmentConfigurationError,
)

# ── Security Exceptions ───────────────────────────────────
from app.core.exceptions.security import (
    AccountLockedError,
    AuthenticationException,
    AuthenticationRequiredError,
    AuthorizationException,
    InvalidCredentialsError,
    MFAInvalidError,
    MFARequiredError,
    PermissionDeniedError,
    RoleInsufficientError,
    SecurityException,
    SuspiciousActivityError,
    TokenExpiredError,
    TokenInvalidError,
    TokenRevokedError,
)

# ── Plugin Exceptions ─────────────────────────────────────
from app.core.exceptions.plugin import (
    PluginException,
    PluginExecutionError,
    PluginInitializationError,
    PluginDependencyError,
    PluginLoadError,
    PluginNotFoundError,
    PluginVersionError,
)

# ── Queue Exceptions ──────────────────────────────────────
from app.core.exceptions.queue import (
    MessageSerializationError,
    QueueConnectionError,
    QueueConsumeError,
    QueueException,
    QueueFullError,
    QueuePublishError,
)

# ── AI Exceptions ─────────────────────────────────────────
from app.core.exceptions.ai import (
    AIException,
    AIInvalidRequestError,
    AIModelNotFoundError,
    AIProcessingError,
    AIProviderUnavailableError,
    AIQuotaExceededError,
    AIRateLimitError,
)

# ── API Exceptions ────────────────────────────────────────
from app.core.exceptions.api import (
    APIException,
    InternalAPIError,
    MethodNotAllowedError,
    PayloadTooLargeError,
    RateLimitError,
    ResourceNotFoundError,
    UnsupportedMediaTypeError,
)

# ── Catalog ───────────────────────────────────────────────
from app.core.exceptions.catalog import (
    ErrorDefinition,
    get_all_definitions,
    get_definitions_by_category,
    get_error_definition,
)

# ── Mapper ────────────────────────────────────────────────
from app.core.exceptions.mapper import (
    ExceptionMapper,
    get_exception_mapper,
    map_exception,
)

# ── Translator ────────────────────────────────────────────
from app.core.exceptions.translator import (
    DeveloperTranslator,
    MessageTranslator,
    UserTranslator,
    get_developer_translator,
    get_translator,
    get_user_translator,
)

# ── Serializer ────────────────────────────────────────────
from app.core.exceptions.serializer import (
    ExceptionSerializer,
    ValidationExceptionSerializer,
    get_serializer,
    get_validation_serializer,
    serialize_exception,
)

# ── Problem Details ───────────────────────────────────────
from app.core.exceptions.problem_details import (
    ErrorResponse,
    ProblemDetails,
    ValidationProblemDetails,
    create_problem_response,
)

# ── Recovery ──────────────────────────────────────────────
from app.core.exceptions.handlers import (
    CircuitBreakerStrategy,
    DeadLetterQueueStrategy,
    FallbackStrategy,
    RecoveryChain,
    RecoveryStrategy,
    RetryPolicy,
    RetryStrategy,
)

# ── Middleware ─────────────────────────────────────────────
from app.core.exceptions.middleware import (
    AuditLoggingMiddleware,
    CorrelationIdMiddleware,
    ExceptionMiddleware,
    GlobalExceptionHandler,
    ProblemDetailsMiddleware,
    RequestLoggingMiddleware,
    SecurityLoggingMiddleware,
)

# ── Context ───────────────────────────────────────────────
from app.core.exceptions.context import (
    ErrorContextBuilder,
    bind_error_context,
    clear_error_context,
    get_error_context,
    raise_with_context,
    set_error_context,
)


__all__ = [
    # Base
    "SentinelException",
    "ErrorContext",
    # Constants
    "Severity",
    "Category",
    "CodePrefix",
    "HttpStatus",
    # Error Codes
    "ErrorCode",
    "ConfigErrors",
    "AuthErrors",
    "DatabaseErrors",
    "NetworkErrors",
    "AIErrors",
    "PluginErrors",
    "QueueErrors",
    "ValidationErrors",
    "APIErrors",
    "ReportingErrors",
    "SecurityErrors",
    "AssessmentErrors",
    "get_error_code",
    "get_all_codes",
    # Domain
    "DomainException",
    "EntityNotFoundError",
    "EntityAlreadyExistsError",
    "InvalidEntityStateError",
    "BusinessRuleViolationError",
    "AssessmentNotFoundError",
    "AssessmentExecutionError",
    "ReportGenerationError",
    "ReportNotFoundError",
    # Application
    "ApplicationException",
    "ServiceUnavailableError",
    "ServiceTimeoutError",
    "OperationFailedError",
    "DependencyError",
    "ConcurrencyError",
    "RateLimitExceededError",
    "ExternalServiceError",
    # Infrastructure
    "InfrastructureException",
    "DatabaseException",
    "DatabaseConnectionError",
    "DatabaseQueryError",
    "DatabaseConstraintError",
    "DatabaseTimeoutError",
    "NetworkException",
    "ConnectionError",
    "NetworkTimeoutError",
    "DNSError",
    "SSLError",
    "FileSystemException",
    "FileNotFoundError",
    "FileAccessError",
    "CacheException",
    "CacheConnectionError",
    "CacheOperationError",
    "SerializationException",
    # Validation
    "ValidationException",
    "FieldError",
    "FieldRequiredError",
    "FieldFormatError",
    "FieldRangeError",
    "FieldLengthError",
    "FieldDuplicateError",
    "FieldEnumError",
    "FieldReferenceError",
    "CompoundValidationError",
    # Configuration
    "ConfigurationException",
    "ConfigurationFileNotFoundError",
    "ConfigurationValueError",
    "ConfigurationMissingError",
    "ConfigurationParseError",
    "EnvironmentConfigurationError",
    # Security
    "SecurityException",
    "AuthenticationException",
    "AuthenticationRequiredError",
    "InvalidCredentialsError",
    "TokenExpiredError",
    "TokenInvalidError",
    "AccountLockedError",
    "MFARequiredError",
    "MFAInvalidError",
    "AuthorizationException",
    "PermissionDeniedError",
    "RoleInsufficientError",
    "TokenRevokedError",
    "SuspiciousActivityError",
    # Plugin
    "PluginException",
    "PluginNotFoundError",
    "PluginLoadError",
    "PluginInitializationError",
    "PluginDependencyError",
    "PluginVersionError",
    "PluginExecutionError",
    # Queue
    "QueueException",
    "QueueConnectionError",
    "QueuePublishError",
    "QueueConsumeError",
    "QueueFullError",
    "MessageSerializationError",
    # AI
    "AIException",
    "AIProviderUnavailableError",
    "AIRateLimitError",
    "AIInvalidRequestError",
    "AIProcessingError",
    "AIModelNotFoundError",
    "AIQuotaExceededError",
    # API
    "APIException",
    "ResourceNotFoundError",
    "MethodNotAllowedError",
    "RateLimitError",
    "PayloadTooLargeError",
    "UnsupportedMediaTypeError",
    "InternalAPIError",
    # Catalog
    "ErrorDefinition",
    "get_error_definition",
    "get_all_definitions",
    "get_definitions_by_category",
    # Mapper
    "ExceptionMapper",
    "get_exception_mapper",
    "map_exception",
    # Translator
    "MessageTranslator",
    "DeveloperTranslator",
    "UserTranslator",
    "get_translator",
    "get_developer_translator",
    "get_user_translator",
    # Serializer
    "ExceptionSerializer",
    "ValidationExceptionSerializer",
    "get_serializer",
    "get_validation_serializer",
    "serialize_exception",
    # Problem Details
    "ProblemDetails",
    "ValidationProblemDetails",
    "ErrorResponse",
    "create_problem_response",
    # Recovery
    "RecoveryStrategy",
    "RecoveryChain",
    "RetryStrategy",
    "RetryPolicy",
    "CircuitBreakerStrategy",
    "FallbackStrategy",
    "DeadLetterQueueStrategy",
    # Middleware
    "ExceptionMiddleware",
    "GlobalExceptionHandler",
    "RequestLoggingMiddleware",
    "ProblemDetailsMiddleware",
    "AuditLoggingMiddleware",
    "SecurityLoggingMiddleware",
    "CorrelationIdMiddleware",
    # Context
    "ErrorContextBuilder",
    "get_error_context",
    "set_error_context",
    "clear_error_context",
    "bind_error_context",
    "raise_with_context",
]
