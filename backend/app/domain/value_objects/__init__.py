"""Domain value objects for Sentinel SIEM.

Immutable value objects that represent business concepts.
Each value object is self-validating and framework-independent.

No infrastructure dependencies.
"""

from app.domain.value_objects.email import Email
from app.domain.value_objects.hostname import Hostname
from app.domain.value_objects.ip_address import IPAddress
from app.domain.value_objects.mac_address import MACAddress
from app.domain.value_objects.port import Port
from app.domain.value_objects.severity import Severity
from app.domain.value_objects.risk_score import RiskScore
from app.domain.value_objects.asset_type import AssetType, AssetCategory
from app.domain.value_objects.finding_status import FindingStatus
from app.domain.value_objects.report_type import ReportType
from app.domain.value_objects.plugin_state import PluginState

__all__ = [
    "Email",
    "Hostname",
    "IPAddress",
    "MACAddress",
    "Port",
    "Severity",
    "RiskScore",
    "AssetType",
    "AssetCategory",
    "FindingStatus",
    "ReportType",
    "PluginState",
]
