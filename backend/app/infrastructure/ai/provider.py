"""AI Provider for Sentinel SIEM.

Base AI provider interface and common abstractions.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any
from dataclasses import dataclass


@dataclass
class AIConfig:
    """AI provider configuration."""

    provider: str = "openai"
    model: str = "gpt-4"
    api_key: str = ""
    base_url: str = ""
    temperature: float = 0.7
    max_tokens: int = 2000
    timeout: float = 60.0


@dataclass
class AIPrompt:
    """AI prompt structure."""

    system: str = ""
    user: str = ""
    context: str = ""


@dataclass
class AIResponse:
    """AI response structure."""

    content: str
    model: str = ""
    tokens_used: int = 0
    finish_reason: str = ""
    metadata: dict[str, Any] | None = None


class AIProvider(ABC):
    """Abstract AI provider interface.

    Example:
        provider = OpenAIProvider(config)
        response = await provider.generate(AIPrompt(
            system="You are a security expert.",
            user="Analyze this vulnerability...",
        ))
    """

    @abstractmethod
    async def generate(
        self,
        prompt: AIPrompt,
        **kwargs: Any,
    ) -> AIResponse:
        """Generate AI response.

        Args:
            prompt: The prompt structure.
            **kwargs: Additional parameters.

        Returns:
            AI response.
        """
        ...

    @abstractmethod
    async def generate_stream(
        self,
        prompt: AIPrompt,
        **kwargs: Any,
    ):
        """Generate streaming AI response.

        Args:
            prompt: The prompt structure.
            **kwargs: Additional parameters.

        Yields:
            Response chunks.
        """
        ...

    @abstractmethod
    async def health_check(self) -> bool:
        """Check if provider is available.

        Returns:
            True if available.
        """
        ...
