"""
Ollama backend for AIMAL.
Uses Codestral (or any Ollama model) with tool calling support.
"""

import asyncio
import logging
import uuid
from typing import AsyncIterator

import ollama as ollama_client

from backends import AIResponse, BaseBackend, ToolCall

logger = logging.getLogger(__name__)


class OllamaBackend(BaseBackend):
    def __init__(self, config: dict):
        self.host = config.get("host", "http://localhost:11434")
        self.model = config.get("model", "codestral")
        self.client = ollama_client.Client(host=self.host)

    async def complete(
        self,
        messages: list[dict],
        tools: list[dict] | None = None,
        system: str | None = None,
    ) -> AIResponse:
        ollama_messages = self._convert_messages(messages, system)
        ollama_tools = self._convert_tools(tools) if tools else None

        kwargs = {
            "model": self.model,
            "messages": ollama_messages,
        }
        if ollama_tools:
            kwargs["tools"] = ollama_tools

        try:
            response = await asyncio.to_thread(
                self.client.chat, **kwargs
            )
        except Exception as e:
            logger.error(f"Ollama error: {e}")
            return AIResponse(
                text=f"[Ollama Error: {e}]",
                stop_reason="error",
            )

        return self._parse_response(response)

    async def stream_complete(
        self,
        messages: list[dict],
        tools: list[dict] | None = None,
        system: str | None = None,
    ) -> AsyncIterator[str]:
        ollama_messages = self._convert_messages(messages, system)

        async def _stream():
            stream = await asyncio.to_thread(
                self.client.chat,
                model=self.model,
                messages=ollama_messages,
                stream=True,
            )
            for chunk in stream:
                content = chunk.get("message", {}).get("content", "")
                if content:
                    yield content

        async for chunk in _stream():
            yield chunk

    def _convert_messages(self, messages: list[dict], system: str | None) -> list[dict]:
        converted = []
        if system:
            converted.append({"role": "system", "content": system})

        for msg in messages:
            role = msg["role"]
            content = msg["content"]

            if role == "user":
                if isinstance(content, list):
                    # Could contain tool_result blocks
                    text_parts = []
                    for block in content:
                        if block.get("type") == "tool_result":
                            text_parts.append(f"[Tool result for {block.get('tool_use_id', '?')}]:\n{block.get('content', '')}")
                        elif block.get("type") == "text":
                            text_parts.append(block["text"])
                    converted.append({"role": "user", "content": "\n\n".join(text_parts)})
                else:
                    converted.append({"role": "user", "content": content})

            elif role == "assistant":
                if isinstance(content, list):
                    # May contain text + tool_use blocks
                    text_parts = []
                    tool_calls = []
                    for block in content:
                        if block.get("type") == "text":
                            text_parts.append(block["text"])
                        elif block.get("type") == "tool_use":
                            tool_calls.append({
                                "function": {
                                    "name": block["name"],
                                    "arguments": block["input"],
                                }
                            })
                    ollama_msg = {"role": "assistant", "content": "\n".join(text_parts)}
                    if tool_calls:
                        ollama_msg["tool_calls"] = tool_calls
                    converted.append(ollama_msg)
                else:
                    converted.append({"role": "assistant", "content": content})

        return converted

    def _convert_tools(self, tools: list[dict]) -> list[dict]:
        # Anthropic tool schema → Ollama tool schema
        ollama_tools = []
        for tool in tools:
            ollama_tools.append({
                "type": "function",
                "function": {
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "parameters": tool.get("input_schema", {}),
                }
            })
        return ollama_tools

    def _parse_response(self, response) -> AIResponse:
        message = response.get("message", {})
        text = message.get("content", "")
        raw_tool_calls = message.get("tool_calls", [])

        tool_calls = []
        for tc in raw_tool_calls:
            fn = tc.get("function", {})
            tool_calls.append(ToolCall(
                id=str(uuid.uuid4()),
                name=fn.get("name", ""),
                input=fn.get("arguments", {}),
            ))

        stop_reason = "tool_use" if tool_calls else "end_turn"
        if response.get("done_reason") == "length":
            stop_reason = "max_tokens"

        return AIResponse(
            text=text,
            stop_reason=stop_reason,
            tool_calls=tool_calls,
        )
