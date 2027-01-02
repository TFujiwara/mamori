"""Backend para Anthropic (Claude) vía su API HTTP (/v1/messages).

Transporte httpx crudo (como el backend Ollama): no necesita el paquete
`anthropic`. La API de Anthropic NO es compatible con OpenAI — auth por
header `x-api-key`, `system` como parámetro de primer nivel (no un
mensaje) y respuesta en bloques de contenido —, por eso merece backend
propio en vez de un `base_url` del compatible-OpenAI. El contrato del
framework se mantiene: el agente nunca sabe qué backend hay detrás.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import httpx

from mamori.llm.base import BaseLLM, LLMResult, Message
from mamori.llm.errors import NetworkError

API_VERSION = "2023-06-01"
DEFAULT_BASE_URL = "https://api.anthropic.com"
DEFAULT_MODEL = "claude-sonnet-4-5"


def _response_status(resp) -> int:
    """Estado HTTP de la respuesta.

    httpx expone `status_code`; los dobles de prueba (test_anthropic.py) y
    la spec de referencia exponen `status`. Se acepta cualquiera de los dos
    (misma convención que ollama.py).
    """
    status = getattr(resp, "status", None)
    return resp.status_code if status is None else status


class AnthropicLLM(BaseLLM):
    """Backend para Anthropic (Claude) vía /v1/messages.

    `api_key` es obligatoria en la práctica (la CLI deniega tipada antes
    de construir el backend si falta ANTHROPIC_API_KEY en el entorno);
    `base_url` permite apuntar a un proxy que hable el formato de
    Anthropic. `max_tokens` es un parámetro OBLIGATORIO de la API de
    Anthropic: el default (1024) cubre las respuestas del framework
    (bloques de análisis y propuestas JSON); ajustar si el uso lo pide.
    """

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        api_key: str = "",
        base_url: str | None = None,
        max_tokens: int = 1024,
        timeout: float = 300.0,
    ):
        self.model = model
        self.api_key = api_key
        self.base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        self.max_tokens = max_tokens
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        return {
            "x-api-key": self.api_key,
            "anthropic-version": API_VERSION,
            "content-type": "application/json",
        }

    @staticmethod
    def _split_messages(
        messages: list[Message],
    ) -> tuple[str, list[dict[str, str]]]:
        """Anthropic no acepta el rol system dentro de messages: es el
        parámetro `system` de primer nivel. user/assistant pasan tal cual."""
        system = "\n".join(m.content for m in messages if m.role == "system")
        rest = [
            {"role": m.role, "content": m.content}
            for m in messages
            if m.role != "system"
        ]
        return system, rest

    def _payload(self, messages: list[Message], stream: bool) -> dict[str, Any]:
        system, rest = self._split_messages(messages)
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": rest,
            "stream": stream,
        }
        if system:
            payload["system"] = system
        return payload

    def chat(self, messages: list[Message]) -> LLMResult:
        url = f"{self.base_url}/v1/messages"
        resp = httpx.post(
            url,
            json=self._payload(messages, stream=False),
            headers=self._headers(),
            timeout=self.timeout,
        )
        status = _response_status(resp)
        if status != 200:
            raise NetworkError(f"Anthropic respondió {status} en {url}")
        data = resp.json()
        if "content" not in data:
            raise NetworkError("la respuesta de Anthropic no trae content")
        text = "".join(
            block.get("text", "")
            for block in data["content"]
            if block.get("type") == "text"
        )
        usage = data.get("usage") or {}
        return LLMResult(
            text=text,
            tokens_used=(usage.get("input_tokens") or 0)
            + (usage.get("output_tokens") or 0),
        )

    def chat_stream(self, messages: list[Message]) -> Iterator[str]:
        url = f"{self.base_url}/v1/messages"
        with httpx.stream(
            "POST",
            url,
            json=self._payload(messages, stream=True),
            headers=self._headers(),
            timeout=self.timeout,
        ) as resp:
            status = _response_status(resp)
            if status != 200:
                raise NetworkError(f"Anthropic respondió {status} en {url}")
            # SSE de Anthropic: una línea por evento con prefijo "data: ".
            # Los eventos que no son delta de texto se ignoran (message_start,
            # content_block_start/stop, message_delta, message_stop).
            for line in resp.iter_lines():
                if not line.startswith("data: "):
                    continue
                event = json.loads(line[len("data: ") :])
                if event.get("type") != "content_block_delta":
                    continue
                delta = event.get("delta") or {}
                text = delta.get("text", "")
                if delta.get("type") == "text_delta" and text:
                    yield text