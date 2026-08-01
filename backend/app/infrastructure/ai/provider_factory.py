"""AI Provider Factory for Sentinel SIEM.

Factory for creating AI provider instances.
"""

from __future__ import annotations

from app.infrastructure.ai.provider import AIConfig, AIProvider
from app.infrastructure.ai.openai_adapter import OpenAIProvider
from app.infrastructure.ai.ollama_adapter import OllamaProvider


class AIProviderFactory:
    """Factory for creating AI provider instances.

    Example:
        factory = AIProviderFactory()
        provider = factory.create(AIConfig(
            provider="openai",
            api_key="sk-...",
            model="gpt-4",
        ))
    """

    @staticmethod
    def create(config: AIConfig) -> AIProvider:
        """Create an AI provider based on configuration.

        Args:
            config: AI configuration.

        Returns:
            AI provider instance.

        Raises:
            ValueError: If provider is not supported.
        """
        providers = {
            "openai": OpenAIProvider,
            "ollama": OllamaProvider,
        }

        provider_class = providers.get(config.provider)
        if provider_class is None:
            raise ValueError(f"Unsupported AI provider: {config.provider}")

        return provider_class(config)

    @staticmethod
    def supported_providers() -> list[str]:
        """Get list of supported providers.

        Returns:
            List of provider names.
        """
        return ["openai", "ollama"]
