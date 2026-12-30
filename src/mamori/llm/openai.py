"""Backend para APIs compatibles con OpenAI (OpenAI, vLLM, LM Studio...)."""

from __future__ import annotations

from collections.abc import Iterator

from mamori.llm.base import BaseLLM, LLMResult, Message


class OpenAICompatibleLLM(BaseLLM):
    """Backend para APIs compatibles con OpenAI (OpenAI, vLLM, localai...).

    El paquete `openai` se importa de forma perezosa: solo hace falta
    cuando se va a hablar de verdad con el backend.
    """

    def __init__(
        self,
        model: str = "gpt-4o",
        base_url: str | None = None,
        api_key: str | None = None,
    ):
        self.model = model
        self.base_url = base_url
        self.api_key = api_key
        self._client = None

    def _get_client(self):
        if self._client is None:
            from openai import OpenAI  # type: ignore[import-not-found]

            kwargs: dict[str, str] = {}
            if self.base_url:
                kwargs["base_url"] = self.base_url
            if self.api_key:
                kwargs["api_key"] = self.api_key
            self._client = OpenAI(**kwargs)
        return self._client

    def chat(self, messages: list[Message]) -> LLMResult:
        formatted = [{"role": m.role, "content": m.content} for m in messages]
        client = self._get_client()
        resp = client.chat.completions.create(messages=formatted, model=self.model)
        usage = resp.usage
        return LLMResult(
            text=resp.choices[0].message.content,
            tokens_used=(usage.prompt_tokens or 0) + (usage.completion_tokens or 0),
        )

    def chat_stream(self, messages: list[Message]) -> Iterator[str]:
        formatted = [{"role": m.role, "content": m.content} for m in messages]
        client = self._get_client()
        resp = client.chat.completions.create(
            messages=formatted, model=self.model, stream=True
        )
        for chunk in resp:
            delta = chunk.choices[0].delta
            if delta.content:
                yield delta.content
