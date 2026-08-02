"""Correlation Engine for Sentinel SIEM.

Finding correlation engine components.
"""

from app.correlation.models.correlated_finding import CorrelatedFinding
from app.correlation.models.correlation_group import CorrelationGroup
from app.correlation.models.correlation_rule import CorrelationRule, RuleMatch
from app.correlation.models.evidence_bundle import EvidenceBundle
from app.correlation.models.confidence import ConfidenceScore
from app.correlation.models.provenance import ProvenanceRecord, ProvenanceChain
from app.correlation.engine.correlator import CorrelationEngine
from app.correlation.engine.matcher import FindingMatcher
from app.correlation.engine.scorer import FindingScorer
from app.correlation.engine.merger import FindingMerger
from app.correlation.engine.deduplicator import FindingDeduplicator
from app.correlation.engine.registry import RuleRegistry
from app.correlation.engine.pipeline import CorrelationPipeline
from app.correlation.metrics.metrics import CorrelationMetrics

__all__ = [
    "CorrelatedFinding",
    "CorrelationGroup",
    "CorrelationRule",
    "RuleMatch",
    "EvidenceBundle",
    "ConfidenceScore",
    "ProvenanceRecord",
    "ProvenanceChain",
    "CorrelationEngine",
    "FindingMatcher",
    "FindingScorer",
    "FindingMerger",
    "FindingDeduplicator",
    "RuleRegistry",
    "CorrelationPipeline",
    "CorrelationMetrics",
]
