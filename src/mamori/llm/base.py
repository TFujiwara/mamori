from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class Message:
    role: str  # system, user, assistant
    content: str


@dataclass
class LLMResult:
    text: str
    tokens_used: int = 0


class BaseLLM(ABC):
    """Interfaz común para todos los backends LLM."""

    @abstractmethod
    def chat(self, messages: list[Message]) -> LLMResult:
        """Envía un chat y devuelve la respuesta del modelo."""
        ...

    @abstractmethod
    def chat_stream(self, messages: list[Message]):
        """Genera tokens a medida (streaming)."""
        ...
