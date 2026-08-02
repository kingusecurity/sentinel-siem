"""Normalization Engine for Sentinel SIEM.

Finding normalization engine components.
"""

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.engine.normalizer import NormalizationEngine
from app.normalization.engine.registry import AdapterRegistry
from app.normalization.engine.dispatcher import NormalizationDispatcher
from app.normalization.engine.validator import FindingValidator
from app.normalization.engine.pipeline import NormalizationPipeline
from app.normalization.metrics.metrics import NormalizationMetrics

__all__ = [
    "CanonicalFinding",
    "NormalizationEngine",
    "AdapterRegistry",
    "NormalizationDispatcher",
    "FindingValidator",
    "NormalizationPipeline",
    "NormalizationMetrics",
]
