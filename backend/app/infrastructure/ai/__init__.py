"""AI infrastructure for Sentinel SIEM.

OpenAI and Ollama integration for AI-powered analysis.
"""

from app.infrastructure.ai.provider import AIConfig, AIPrompt, AIResponse, AIProvider
from app.infrastructure.ai.openai_adapter import OpenAIProvider
from app.infrastructure.ai.ollama_adapter import OllamaProvider
from app.infrastructure.ai.provider_factory import AIProviderFactory

__all__ = [
    "AIConfig",
    "AIPrompt",
    "AIResponse",
    "AIProvider",
    "OpenAIProvider",
    "OllamaProvider",
    "AIProviderFactory",
]
