"""OpenAI Adapter for Sentinel SIEM.

OpenAI API integration for AI-powered analysis.
"""

from __future__ import annotations

from typing import Any, AsyncIterator

from app.infrastructure.ai.provider import (
    AIConfig,
    AIPrompt,
    AIResponse,
    AIProvider,
)


class OpenAIProvider(AIProvider):
    """OpenAI API provider.

    Example:
        config = AIConfig(provider="openai", api_key="sk-...")
        provider = OpenAIProvider(config)
        response = await provider.generate(AIPrompt(
            system="You are a security analyst.",
            user="Analyze this scan result...",
        ))
    """

    def __init__(self, config: AIConfig) -> None:
        """Initialize the OpenAI provider.

        Args:
            config: AI configuration.
        """
        self._config = config
        self._client = None

    async def initialize(self) -> None:
        """Initialize the OpenAI client."""
        try:
            from openai import AsyncOpenAI

            self._client = AsyncOpenAI(
                api_key=self._config.api_key,
                base_url=self._config.base_url or None,
                timeout=self._config.timeout,
            )
        except ImportError:
            raise RuntimeError("openai package not installed")

    async def generate(
        self,
        prompt: AIPrompt,
        **kwargs: Any,
    ) -> AIResponse:
        """Generate AI response using OpenAI API.

        Args:
            prompt: The prompt structure.
            **kwargs: Additional parameters.

        Returns:
            AI response.
        """
        if self._client is None:
            raise RuntimeError("OpenAI client not initialized")

        messages = []
        if prompt.system:
            messages.append({"role": "system", "content": prompt.system})
        if prompt.context:
            messages.append({"role": "system", "content": f"Context: {prompt.context}"})
        messages.append({"role": "user", "content": prompt.user})

        response = await self._client.chat.completions.create(
            model=self._config.model,
            messages=messages,
            temperature=kwargs.get("temperature", self._config.temperature),
            max_tokens=kwargs.get("max_tokens", self._config.max_tokens),
        )

        choice = response.choices[0]

        return AIResponse(
            content=choice.message.content or "",
            model=response.model,
            tokens_used=response.usage.total_tokens if response.usage else 0,
            finish_reason=choice.finish_reason or "",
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
            raise RuntimeError("OpenAI client not initialized")

        messages = []
        if prompt.system:
            messages.append({"role": "system", "content": prompt.system})
        if prompt.context:
            messages.append({"role": "system", "content": f"Context: {prompt.context}"})
        messages.append({"role": "user", "content": prompt.user})

        stream = await self._client.chat.completions.create(
            model=self._config.model,
            messages=messages,
            temperature=kwargs.get("temperature", self._config.temperature),
            max_tokens=kwargs.get("max_tokens", self._config.max_tokens),
            stream=True,
        )

        async for chunk in stream:
            if chunk.choices[0].delta.content:
                yield chunk.choices[0].delta.content

    async def health_check(self) -> bool:
        """Check if OpenAI API is available.

        Returns:
            True if available.
        """
        if self._client is None:
            return False

        try:
            await self._client.models.list()
            return True
        except Exception:
            return False
