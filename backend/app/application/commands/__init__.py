"""Application Commands for Sentinel SIEM.

Commands represent state-changing operations in the CQRS pattern.
Each command is immutable and contains only data.

No infrastructure dependencies.
"""

from app.application.commands.assessment import (
    CreateAssessmentCommand,
    StartAssessmentCommand,
    CompleteAssessmentCommand,
    CancelAssessmentCommand,
    AddAssetToAssessmentCommand,
    RemoveAssetFromAssessmentCommand,
    DeleteAssessmentCommand,
    UpdateAssessmentCommand,
)

from app.application.commands.asset import (
    RegisterAssetCommand,
    UpdateAssetCommand,
    DeleteAssetCommand,
    MarkAssetCriticalCommand,
    MarkAssetNotCriticalCommand,
    BulkRegisterAssetsCommand,
)

from app.application.commands.finding import (
    DiscoverFindingCommand,
    AcknowledgeFindingCommand,
    ResolveFindingCommand,
    MarkFindingFalsePositiveCommand,
    AcceptFindingCommand,
    UpdateFindingCommand,
    DeleteFindingCommand,
    BulkResolveFindingsCommand,
)

from app.application.commands.report import (
    CreateReportCommand,
    GenerateReportCommand,
    ApproveReportCommand,
    DistributeReportCommand,
    DeleteReportCommand,
    UpdateReportCommand,
    PublishReportCommand,
)

from app.application.commands.plugin import (
    LoadPluginCommand,
    ActivatePluginCommand,
    DeactivatePluginCommand,
    PausePluginCommand,
    UnloadPluginCommand,
    UpdatePluginConfigCommand,
    DisablePluginCommand,
    ResetPluginErrorCommand,
)

from app.application.commands.organization import (
    CreateOrganizationCommand,
    UpdateOrganizationCommand,
    DeleteOrganizationCommand,
    AddUserToOrganizationCommand,
    RemoveUserFromOrganizationCommand,
    AddAssetToOrganizationCommand,
    RemoveAssetFromOrganizationCommand,
    DeactivateOrganizationCommand,
    ActivateOrganizationCommand,
    UpdateOrganizationSettingsCommand,
)

__all__ = [
    # Assessment
    "CreateAssessmentCommand",
    "StartAssessmentCommand",
    "CompleteAssessmentCommand",
    "CancelAssessmentCommand",
    "AddAssetToAssessmentCommand",
    "RemoveAssetFromAssessmentCommand",
    "DeleteAssessmentCommand",
    "UpdateAssessmentCommand",
    # Asset
    "RegisterAssetCommand",
    "UpdateAssetCommand",
    "DeleteAssetCommand",
    "MarkAssetCriticalCommand",
    "MarkAssetNotCriticalCommand",
    "BulkRegisterAssetsCommand",
    # Finding
    "DiscoverFindingCommand",
    "AcknowledgeFindingCommand",
    "ResolveFindingCommand",
    "MarkFindingFalsePositiveCommand",
    "AcceptFindingCommand",
    "UpdateFindingCommand",
    "DeleteFindingCommand",
    "BulkResolveFindingsCommand",
    # Report
    "CreateReportCommand",
    "GenerateReportCommand",
    "ApproveReportCommand",
    "DistributeReportCommand",
    "DeleteReportCommand",
    "UpdateReportCommand",
    "PublishReportCommand",
    # Plugin
    "LoadPluginCommand",
    "ActivatePluginCommand",
    "DeactivatePluginCommand",
    "PausePluginCommand",
    "UnloadPluginCommand",
    "UpdatePluginConfigCommand",
    "DisablePluginCommand",
    "ResetPluginErrorCommand",
    # Organization
    "CreateOrganizationCommand",
    "UpdateOrganizationCommand",
    "DeleteOrganizationCommand",
    "AddUserToOrganizationCommand",
    "RemoveUserFromOrganizationCommand",
    "AddAssetToOrganizationCommand",
    "RemoveAssetFromOrganizationCommand",
    "DeactivateOrganizationCommand",
    "ActivateOrganizationCommand",
    "UpdateOrganizationSettingsCommand",
]
