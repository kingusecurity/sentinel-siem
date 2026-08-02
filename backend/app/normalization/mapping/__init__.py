"""Normalization Mapping for Sentinel SIEM.

Scanner-specific mapping utilities.
"""

from app.normalization.mapping.severity_mapper import SeverityMapper
from app.normalization.mapping.protocol_mapper import ProtocolMapper
from app.normalization.mapping.service_mapper import ServiceMapper
from app.normalization.mapping.cve_mapper import CVEMapper
from app.normalization.mapping.cwe_mapper import CWEMapper

__all__ = [
    "SeverityMapper",
    "ProtocolMapper",
    "ServiceMapper",
    "CVEMapper",
    "CWEMapper",
]
