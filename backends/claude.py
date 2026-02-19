"""
Anthropic Claude backend for AIMAL.
Uses claude-sonnet-4-6 with native tool_use support.
"""

import asyncio
import logging
from typing import AsyncIterator

import anthropic

from backends import AIResponse, BaseBackend, ToolCall

logger = logging.getLogger(__name__)


class ClaudeBackend(BaseBackend):
    def __init__(self, config: dict):
        api_key = config.get("api_key", "")
        if not api_key:
            raise ValueError(
                "Claude API key not set. Run install.sh or add your key to config.yaml under claude.api_key"
            )
        self.client = anthropic.Anthropic(api_key=api_key)
        self.model = config.get("model", "claude-sonnet-4-6")
        self.max_tokens = config.get("max_tokens", 8192)

    async def complete(
        self,
        messages: list[dict],
        tools: list[dict] | None = None,
        system: str | None = None,
    ) -> AIResponse:
        kwargs = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": messages,
        }
        if system:
            kwargs["system"] = system
        if tools:
            kwargs["tools"] = tools

        try:
            response = await asyncio.to_thread(
                self.client.messages.create, **kwargs
            )
        except anthropic.APIError as e:
            logger.error(f"Claude API error: {e}")
            return AIResponse(
                text=f"[API Error: {e}]",
                stop_reason="error",
            )

        return self._parse_response(response)

    async def stream_complete(
        self,
        messages: list[dict],
        tools: list[dict] | None = None,
        system: str | None = None,
    ) -> AsyncIterator[str]:
        kwargs = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": messages,
        }
        if system:
            kwargs["system"] = system

        async def _stream():
            with self.client.messages.stream(**kwargs) as stream:
                for text in stream.text_stream:
                    yield text

        async for chunk in _stream():
            yield chunk

    def _parse_response(self, response) -> AIResponse:
        text_parts = []
        tool_calls = []

        for block in response.content:
            if block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                tool_calls.append(ToolCall(
                    id=block.id,
                    name=block.name,
                    input=block.input,
                ))

        return AIResponse(
            text="\n".join(text_parts),
            stop_reason=response.stop_reason,
            tool_calls=tool_calls,
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
        )
