"""Validators for Sentinel SIEM.

Validation interfaces and validators for commands.
No infrastructure dependencies.

Validators:
- Assessment validators
- Asset validators
- Finding validators
- Report validators
"""

from app.application.validators.assessment import (
    IValidator,
    IAsyncValidator,
    ValidationResult,
)

from app.application.validators.asset import (
    RegisterAssetValidator,
    UpdateAssetValidator,
    DeleteAssetValidator,
)

from app.application.validators.finding import (
    DiscoverFindingValidator,
    AcknowledgeFindingValidator,
    ResolveFindingValidator,
    UpdateFindingValidator,
    DeleteFindingValidator,
)

from app.application.validators.report import (
    CreateReportValidator,
    GenerateReportValidator,
    ApproveReportValidator,
    DistributeReportValidator,
    DeleteReportValidator,
)

__all__ = [
    # Base
    "IValidator",
    "IAsyncValidator",
    "ValidationResult",
    # Asset
    "RegisterAssetValidator",
    "UpdateAssetValidator",
    "DeleteAssetValidator",
    # Finding
    "DiscoverFindingValidator",
    "AcknowledgeFindingValidator",
    "ResolveFindingValidator",
    "UpdateFindingValidator",
    "DeleteFindingValidator",
    # Report
    "CreateReportValidator",
    "GenerateReportValidator",
    "ApproveReportValidator",
    "DistributeReportValidator",
    "DeleteReportValidator",
]
