"""AI Provider Ports for Sentinel SIEM.

Interfaces for AI/ML operations.
No infrastructure dependencies.

Example:
    class AIPort(ABC):
        @abstractmethod
        async def analyze_finding(self, finding: dict) -> dict: ...
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any
from dataclasses import dataclass


@dataclass(frozen=True)
class AIAnalysisResult:
    """Result of AI analysis."""

    confidence: float
    findings: list[str]
    recommendations: list[str]
    risk_assessment: str
    metadata: dict[str, Any] | None = None


class AIPort(ABC):
    """Port for AI operations."""

    @abstractmethod
    async def analyze_finding(self, finding: dict[str, Any]) -> AIAnalysisResult:
        """Analyze a security finding.

        Args:
            finding: The finding data.

        Returns:
            AI analysis result.
        """
        ...

    @abstractmethod
    async def analyze_asset(self, asset: dict[str, Any]) -> AIAnalysisResult:
        """Analyze an asset for vulnerabilities.

        Args:
            asset: The asset data.

        Returns:
            AI analysis result.
        """
        ...

    @abstractmethod
    async def generate_recommendations(
        self,
        findings: list[dict[str, Any]],
    ) -> list[str]:
        """Generate remediation recommendations.

        Args:
            findings: List of findings.

        Returns:
            List of recommendations.
        """
        ...

    @abstractmethod
    async def predict_risk(self, data: dict[str, Any]) -> float:
        """Predict risk score.

        Args:
            data: Input data for prediction.

        Returns:
            Predicted risk score (0.0-100.0).
        """
        ...


class MLPort(ABC):
    """Port for machine learning operations."""

    @abstractmethod
    async def train_model(
        self,
        model_name: str,
        training_data: list[dict[str, Any]],
    ) -> str:
        """Train a model.

        Args:
            model_name: Name of the model.
            training_data: Training data.

        Returns:
            Model version.
        """
        ...

    @abstractmethod
    async def predict(
        self,
        model_name: str,
        model_version: str,
        input_data: dict[str, Any],
    ) -> dict[str, Any]:
        """Get prediction from model.

        Args:
            model_name: Name of the model.
            model_version: Version of the model.
            input_data: Input data.

        Returns:
            Prediction result.
        """
        ...

    @abstractmethod
    async def list_models(self) -> list[dict[str, Any]]:
        """List available models.

        Returns:
            List of model information.
        """
        ...
