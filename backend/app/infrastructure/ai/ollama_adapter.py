"""Ollama Adapter for Sentinel SIEM.

Ollama local LLM integration for AI-powered analysis.
"""

from __future__ import annotations

import json
from typing import Any, AsyncIterator

import httpx

from app.infrastructure.ai.provider import (
    AIConfig,
    AIPrompt,
    AIResponse,
    AIProvider,
)


class OllamaProvider(AIProvider):
    """Ollama local LLM provider.

    Example:
        config = AIConfig(provider="ollama", model="llama3")
        provider = OllamaProvider(config)
        response = await provider.generate(AIPrompt(
            system="You are a security analyst.",
            user="Analyze this vulnerability...",
        ))
    """

    def __init__(self, config: AIConfig) -> None:
        """Initialize the Ollama provider.

        Args:
            config: AI configuration.
        """
        self._config = config
        self._base_url = config.base_url or "http://localhost:11434"
        self._client: httpx.AsyncClient | None = None

    async def initialize(self) -> None:
        """Initialize the Ollama client."""
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            timeout=httpx.Timeout(self._config.timeout),
        )

    async def close(self) -> None:
        """Close the Ollama client."""
        if self._client:
            await self._client.aclose()

    async def generate(
        self,
        prompt: AIPrompt,
        **kwargs: Any,
    ) -> AIResponse:
        """Generate AI response using Ollama API.

        Args:
            prompt: The prompt structure.
            **kwargs: Additional parameters.

        Returns:
            AI response.
        """
        if self._client is None:
            raise RuntimeError("Ollama client not initialized")

        full_prompt = self._build_prompt(prompt)

        response = await self._client.post(
            "/api/generate",
            json={
                "model": self._config.model,
                "prompt": full_prompt,
                "stream": False,
                "options": {
                    "temperature": kwargs.get("temperature", self._config.temperature),
                    "num_predict": kwargs.get("max_tokens", self._config.max_tokens),
                },
            },
        )
        response.raise_for_status()

        data = response.json()

        return AIResponse(
            content=data.get("response", ""),
            model=data.get("model", self._config.model),
            tokens_used=data.get("eval_count", 0),
            finish_reason="stop",
        )

    async def generate_stream(
        self,
        prompt: AIPrompt,
        **kwargs: Any,
    ) -> AsyncIterator[str]:
        """Generate streaming AI response.

        Args:
            prompt: The prompt structure.
            **kwargs: Additional parameters.

        Yields:
            Response content chunks.
        """
        if self._client is None:
            raise RuntimeError("Ollama client not initialized")

        full_prompt = self._build_prompt(prompt)

        async with self._client.stream(
            "POST",
            "/api/generate",
            json={
                "model": self._config.model,
                "prompt": full_prompt,
                "stream": True,
                "options": {
                    "temperature": kwargs.get("temperature", self._config.temperature),
                    "num_predict": kwargs.get("max_tokens", self._config.max_tokens),
                },
            },
        ) as response:
            response.raise_for_status()
            async for line in response.aiter_lines():
                if line:
                    data = json.loads(line)
                    if "response" in data:
                        yield data["response"]

    async def health_check(self) -> bool:
        """Check if Ollama is available.

        Returns:
            True if available.
        """
        if self._client is None:
            return False

        try:
            response = await self._client.get("/api/tags")
            return response.status_code == 200
        except Exception:
            return False

    async def list_models(self) -> list[str]:
        """List available models.

        Returns:
            List of model names.
        """
        if self._client is None:
            return []

        try:
            response = await self._client.get("/api/tags")
            response.raise_for_status()
            data = response.json()
            return [m["name"] for m in data.get("models", [])]
        except Exception:
            return []

    def _build_prompt(self, prompt: AIPrompt) -> str:
        """Build full prompt from components."""
        parts = []
        if prompt.system:
            parts.append(f"[System] {prompt.system}")
        if prompt.context:
            parts.append(f"[Context] {prompt.context}")
        parts.append(f"[User] {prompt.user}")
        return "\n\n".join(parts)
