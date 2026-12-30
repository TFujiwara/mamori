"""Backend para Ollama (modelos locales) vía su API HTTP."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import httpx

from mamori.llm.base import BaseLLM, LLMResult, Message
from mamori.llm.errors import NetworkError


def _response_status(resp) -> int:
    """Estado HTTP de la respuesta.

    httpx expone `status_code`; los dobles de prueba (test_ollama.py) y la
    spec de referencia exponen `status`. Se acepta cualquiera de los dos.
    """
    status = getattr(resp, "status", None)
    return resp.status_code if status is None else status


class OllamaLLM(BaseLLM):
    """Backend para Ollama (modelos locales).

    Habla directo con la API HTTP de Ollama (`/api/chat`) usando httpx,
    sin depender del paquete `ollama`.
    """

    def __init__(
        self,
        model: str = "mistral",
        base_url: str = "http://localhost:11434",
        timeout: float = 300.0,
    ):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _payload(self, messages: list[Message], stream: bool) -> dict[str, Any]:
        return {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "stream": stream,
        }

    def chat(self, messages: list[Message]) -> LLMResult:
        url = f"{self.base_url}/api/chat"
        resp = httpx.post(url, json=self._payload(messages, stream=False), timeout=self.timeout)
        status = _response_status(resp)
        if status != 200:
            raise NetworkError(f"Ollama respondió {status} en {url}")
        data = resp.json()
        return LLMResult(
            text=data["message"]["content"],
            tokens_used=data.get("prompt_eval_count", 0) + data.get("eval_count", 0),
        )

    def chat_stream(self, messages: list[Message]) -> Iterator[str]:
        url = f"{self.base_url}/api/chat"
        with httpx.stream(
            "POST", url, json=self._payload(messages, stream=True), timeout=self.timeout
        ) as resp:
            status = _response_status(resp)
            if status != 200:
                raise NetworkError(f"Ollama respondió {status} en {url}")
            for line in resp.iter_lines():
                if not line.strip():
                    continue
                chunk = json.loads(line)
                content = chunk.get("message", {}).get("content", "")
                if content:
                    yield content
