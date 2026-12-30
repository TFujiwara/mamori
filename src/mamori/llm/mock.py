"""LLM para pruebas: respuestas deterministas basadas en palabras clave."""

from __future__ import annotations

from collections.abc import Iterator

from mamori.llm.base import BaseLLM, LLMResult, Message


class MockLLM(BaseLLM):
    """LLM para pruebas: devuelve respuestas deterministas basadas en palabras clave."""

    def __init__(self, model: str = "mock-model"):
        self.model = model

    def chat(self, messages: list[Message]) -> LLMResult:
        last_msg = messages[-1].content.lower()

        if "brute force" in last_msg or "ssh" in last_msg:
            text = (
                "Se ha detectado un intento de fuerza bruta contra el servicio SSH. "
                "El origen es 192.168.1.100. Se observan múltiples fallos de autenticación "
                "en un periodo corto. Esto coincide con la técnica T1110 de MITRE ATT&CK."
            )
        elif "mimikatz" in last_msg or "lsass" in last_msg:
            text = (
                "Se observa actividad sospechosa en la memoria del proceso lsass.exe. "
                "Posible intento de volcado de credenciales (Credential Dumping, T1003). "
                "El artefacto detectado es un comando de PowerShell no firmado."
            )
        else:
            text = (
                "Análisis completado. No se detectan indicadores críticos de compromiso "
                "en la telemetría proporcionada."
            )

        return LLMResult(text=text, tokens_used=50)

    def chat_stream(self, messages: list[Message]) -> Iterator[str]:
        yield self.chat(messages).text
