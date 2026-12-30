"""Backends LLM de Mamori: interfaz común y adaptadores concretos."""

from mamori.llm.base import BaseLLM, LLMResult, Message
from mamori.llm.errors import NetworkError
from mamori.llm.mock import MockLLM
from mamori.llm.ollama import OllamaLLM
from mamori.llm.openai import OpenAICompatibleLLM

__all__ = [
    "BaseLLM",
    "LLMResult",
    "Message",
    "MockLLM",
    "NetworkError",
    "OllamaLLM",
    "OpenAICompatibleLLM",
]
