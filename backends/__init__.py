"""
Backend abstraction layer for AIMAL.
Both Claude and Ollama backends implement BaseBackend.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import AsyncIterator


@dataclass
class ToolCall:
    id: str
    name: str
    input: dict


@dataclass
class AIResponse:
    text: str
    stop_reason: str          # "tool_use" | "end_turn" | "max_tokens" | "error"
    tool_calls: list[ToolCall] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0


class BaseBackend(ABC):
    @abstractmethod
    async def complete(
        self,
        messages: list[dict],
        tools: list[dict] | None = None,
        system: str | None = None,
    ) -> AIResponse:
        """Send messages and get a complete response (non-streaming)."""
        ...

    @abstractmethod
    async def stream_complete(
        self,
        messages: list[dict],
        tools: list[dict] | None = None,
        system: str | None = None,
    ) -> AsyncIterator[str]:
        """Stream text tokens. Used for text-only (no tool calls) responses."""
        ...
