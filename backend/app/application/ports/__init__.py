"""Application Ports for Sentinel SIEM.

Interfaces that define contracts for infrastructure implementations.
No infrastructure dependencies.

Ports:
- Repository Ports: Data persistence
- Messaging Ports: Message publishing/consuming
- Storage Ports: File and blob storage
- Cache Ports: Caching operations
- Notification Ports: Email, webhook, push notifications
- AI Ports: AI/ML operations
- Scanning Ports: Security scanning operations
"""

from app.application.ports.repositories import (
    AssessmentRepositoryPort,
    AssetRepositoryPort,
    FindingRepositoryPort,
    ReportRepositoryPort,
    PluginRepositoryPort,
    OrganizationRepositoryPort,
)

from app.application.ports.messaging import (
    MessagePublisherPort,
    MessageConsumerPort,
    MessageBrokerPort,
)

from app.application.ports.storage import (
    FileStoragePort,
    BlobStoragePort,
    FileMetadata,
)

from app.application.ports.cache import (
    CachePort,
    DistributedCachePort,
)

from app.application.ports.notification import (
    EmailNotificationPort,
    WebhookNotificationPort,
    PushNotificationPort,
    SlackNotificationPort,
    NotificationMessage,
)

from app.application.ports.ai import (
    AIPort,
    MLPort,
    AIAnalysisResult,
)

from app.application.ports.scanning import (
    VulnerabilityScannerPort,
    ComplianceScannerPort,
    PortScannerPort,
    ScanResult,
)

__all__ = [
    # Repositories
    "AssessmentRepositoryPort",
    "AssetRepositoryPort",
    "FindingRepositoryPort",
    "ReportRepositoryPort",
    "PluginRepositoryPort",
    "OrganizationRepositoryPort",
    # Messaging
    "MessagePublisherPort",
    "MessageConsumerPort",
    "MessageBrokerPort",
    # Storage
    "FileStoragePort",
    "BlobStoragePort",
    "FileMetadata",
    # Cache
    "CachePort",
    "DistributedCachePort",
    # Notifications
    "EmailNotificationPort",
    "WebhookNotificationPort",
    "PushNotificationPort",
    "SlackNotificationPort",
    "NotificationMessage",
    # AI
    "AIPort",
    "MLPort",
    "AIAnalysisResult",
    # Scanning
    "VulnerabilityScannerPort",
    "ComplianceScannerPort",
    "PortScannerPort",
    "ScanResult",
]
