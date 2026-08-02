"""Reporting Templates for Sentinel SIEM.

Template components.
"""

from app.reporting.templates.executive.summary import SummaryTemplate
from app.reporting.templates.executive.risks import RisksTemplate
from app.reporting.templates.executive.recommendations import RecommendationsTemplate
from app.reporting.templates.technical.findings import FindingsTemplate
from app.reporting.templates.technical.assets import AssetsTemplate
from app.reporting.templates.technical.evidence import EvidenceTemplate
from app.reporting.templates.common.cover import CoverTemplate
from app.reporting.templates.common.toc import TOCTemplate
from app.reporting.templates.common.footer import FooterTemplate
from app.reporting.templates.common.branding import BrandingTemplate

__all__ = [
    "SummaryTemplate",
    "RisksTemplate",
    "RecommendationsTemplate",
    "FindingsTemplate",
    "AssetsTemplate",
    "EvidenceTemplate",
    "CoverTemplate",
    "TOCTemplate",
    "FooterTemplate",
    "BrandingTemplate",
]
