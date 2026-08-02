"""Scanner Pipeline for Sentinel SIEM.

Processing pipeline components.
"""

from app.scanners.pipeline.preprocessing import (
    Preprocessor,
    TargetFilterPreprocessor,
    TargetDeduplicator,
    TargetPrioritizer,
    TargetGrouper,
    PreprocessingPipeline,
)
from app.scanners.pipeline.postprocessing import (
    Postprocessor,
    FindingFilterPostprocessor,
    FindingDeduplicator,
    FindingEnricher,
    SummaryGenerator,
    PostprocessingPipeline,
)
from app.scanners.pipeline.normalization import ResultNormalizer
from app.scanners.pipeline.enrichment import (
    ResultEnricher,
    Cvenricher,
    CWEEnricher,
    GeographicEnricher,
    ContextEnricher,
)

__all__ = [
    # Preprocessing
    "Preprocessor",
    "TargetFilterPreprocessor",
    "TargetDeduplicator",
    "TargetPrioritizer",
    "TargetGrouper",
    "PreprocessingPipeline",
    # Postprocessing
    "Postprocessor",
    "FindingFilterPostprocessor",
    "FindingDeduplicator",
    "FindingEnricher",
    "SummaryGenerator",
    "PostprocessingPipeline",
    # Normalization
    "ResultNormalizer",
    # Enrichment
    "ResultEnricher",
    "Cvenricher",
    "CWEEnricher",
    "GeographicEnricher",
    "ContextEnricher",
]
