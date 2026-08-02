"""Correlation Engine for Sentinel SIEM.

Core correlation engine components.
"""

from app.correlation.engine.correlator import CorrelationEngine
from app.correlation.engine.matcher import FindingMatcher
from app.correlation.engine.scorer import FindingScorer
from app.correlation.engine.merger import FindingMerger
from app.correlation.engine.deduplicator import FindingDeduplicator
from app.correlation.engine.registry import RuleRegistry
from app.correlation.engine.pipeline import CorrelationPipeline

__all__ = [
    "CorrelationEngine",
    "FindingMatcher",
    "FindingScorer",
    "FindingMerger",
    "FindingDeduplicator",
    "RuleRegistry",
    "CorrelationPipeline",
]
