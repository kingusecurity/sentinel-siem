"""Normalization Adapters for Sentinel SIEM.

Scanner-specific normalization adapters.
"""

from app.normalization.adapters.base import BaseAdapter
from app.normalization.adapters.nmap import NmapAdapter
from app.normalization.adapters.nuclei import NucleiAdapter
from app.normalization.adapters.nikto import NiktoAdapter
from app.normalization.adapters.zap import ZapAdapter
from app.normalization.adapters.semgrep import SemgrepAdapter
from app.normalization.adapters.generic import GenericAdapter

__all__ = [
    "BaseAdapter",
    "NmapAdapter",
    "NucleiAdapter",
    "NiktoAdapter",
    "ZapAdapter",
    "SemgrepAdapter",
    "GenericAdapter",
]
