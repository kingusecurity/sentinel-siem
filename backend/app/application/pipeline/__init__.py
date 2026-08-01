"""Pipeline Behaviors for Sentinel SIEM.

Middleware pipeline for cross-cutting concerns.
No infrastructure dependencies.

Pipeline behaviors:
- Validation: Request validation
- Authorization: Access control
- Logging: Request/response logging
- Performance: Execution time monitoring
- Transaction: Transaction management
- Exception: Exception handling
"""

from app.application.pipeline.validation import IPipelineBehavior
from app.application.pipeline.authorization import (
    AuthorizationPipeline,
    IAuthorizationService,
)
from app.application.pipeline.logging import LoggingPipeline
from app.application.pipeline.performance import PerformancePipeline
from app.application.pipeline.transaction import TransactionPipeline
from app.application.pipeline.exception import ExceptionPipeline

__all__ = [
    "IPipelineBehavior",
    "AuthorizationPipeline",
    "IAuthorizationService",
    "LoggingPipeline",
    "PerformancePipeline",
    "TransactionPipeline",
    "ExceptionPipeline",
]
