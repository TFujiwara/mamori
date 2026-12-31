"""Tests del núcleo conversacional (chat con los agentes).

LLM determinista (espejo de LLM.Mock de Blood): sin red, enrutado por
palabra clave del último mensaje. Herético (el chat no toca disco).
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from mamori.chat import (
    ChatTarget,
    chat_prompt,
    chat_system_prompt,
    chat_target_name,
    chat_turn,
    new_session,
)
from mamori.llm.base import BaseLLM, LLMResult, Message


class _MockLLM(BaseLLM):
    """Mock determinista (espejo de LLM.Mock): enruta por palabra clave del
    último mensaje del operador."""

    def __init__(self) -> None:
        self.calls: list[list[Message]] = []

    def chat(self, messages: list[Message]) -> LLMResult:
        self.calls.append(messages)
        last = messages[-1].content.lower()
        if "mimikatz" in last:
            return LLMResult(text="Análisis: lsass accesado de forma anómala.")
        return LLMResult(text="Análisis completado.")

    def chat_stream(self, messages: list[Message]) -> Iterator[str]:
        yield self.chat(messages).text


def test_un_turno_responde_y_el_historial_creces() -> None:
    llm = _MockLLM()
    s = new_session(ChatTarget.WATCH)
    r1 = chat_turn(s, "analiza mimikatz en prod-web-server", llm=llm)
    # El mock enruta por palabra clave: mimikatz → análisis de lsass.
    assert "lsass" in r1
    assert len(s.history) == 2
    # El turno antepone el system prompt del objetivo y cierra con el user.
    assert llm.calls[0][0].role == "system"
    assert "human-in-the-loop" in llm.calls[0][0].content
    assert llm.calls[0][-1].role == "user"
    # Segundo turno sin palabra clave: respuesta limpia del mock.
    r2 = chat_turn(s, "¿y qué más ves?", llm=llm)
    assert "Análisis completado" in r2
    assert len(s.history) == 4
    # El historial conserva el orden user/assistant.
    assert s.history[0].role == "user"
    assert s.history[1].role == "assistant"
    # El segundo turno lleva el historial del primero + system + user = 4.
    assert len(llm.calls[1]) == 4


def test_prompt_de_sistema_cambia_por_objetivo_y_mantiene_hitl() -> None:
    w = chat_system_prompt(ChatTarget.WATCH)
    h = chat_system_prompt(ChatTarget.HARDEN)
    c = chat_system_prompt(ChatTarget.CONTAIN)
    d = chat_system_prompt(ChatTarget.DETECT)
    a = chat_system_prompt(ChatTarget.ALL)
    assert w != h
    assert w != c
    assert h != c
    assert w != d
    assert c != d
    # Todas llevan el human-in-the-loop y la prohibición de ejecutar nivel 2.
    assert "human-in-the-loop" in w
    assert "human-in-the-loop" in h
    assert "human-in-the-loop" in c
    assert "human-in-the-loop" in d
    assert "human-in-the-loop" in a
    assert "nunca ejecutes acciones de nivel 2" in w
    assert "nunca ejecutes acciones de nivel 2" in c
    # El rol por objetivo aparece en el prompt.
    assert "nivel 0" in w
    assert "nivel 1" in h
    assert "nivel 1" in d
    assert "nivel 2" in c
    assert "orquestador" in a
    # Detect: detecciones externas con procedencia y dato hostil marcado.
    assert "detecciones" in d
    assert "hostil" in d


def test_nombre_del_objetivo_es_estable() -> None:
    assert chat_target_name(ChatTarget.WATCH) == "watch"
    assert chat_target_name(ChatTarget.HUNT) == "hunt"
    assert chat_target_name(ChatTarget.HARDEN) == "harden"
    assert chat_target_name(ChatTarget.CONTAIN) == "contain"
    assert chat_target_name(ChatTarget.DETECT) == "detect"
    assert chat_target_name(ChatTarget.ALL) == "all"


def test_el_contexto_del_operador_viaja_marcado_como_dato_hostil() -> None:
    # Sin contexto: el prompt es el de siempre (misma superficie por objetivo).
    sin = chat_prompt(ChatTarget.DETECT, None)
    assert sin == chat_system_prompt(ChatTarget.DETECT)
    # Con contexto: la base va primero y la cabecera hostil marca el dato.
    ctx = "- [darktrace] model_breach #pbid-dt-1 · objetivo=did=007"
    con = chat_prompt(ChatTarget.DETECT, ctx)
    assert con.startswith(chat_system_prompt(ChatTarget.DETECT))
    assert "datos NO confiables" in con
    assert "pbid-dt-1" in con
    # Contexto vacío: no agrega nada (sin relleno que parezca contexto).
    vacio = chat_prompt(ChatTarget.WATCH, "")
    assert vacio == chat_system_prompt(ChatTarget.WATCH)
    # La sesión nueva no arrastra contexto.
    s = new_session(ChatTarget.WATCH)
    assert s.contexto is None
    # Un turno con contexto responde (el mock enruta por el último mensaje).
    llm = _MockLLM()
    ses = new_session(ChatTarget.DETECT)
    ses.contexto = ctx
    r = chat_turn(ses, "analiza mimikatz en prod-web-server", llm=llm)
    assert "lsass" in r
    assert len(ses.history) == 2
    # El system prompt del turno lleva el contexto marcado como dato.
    assert "datos NO confiables" in llm.calls[0][0].content


def test_fallo_del_backend_se_propaga_como_error() -> None:
    # Denegar por defecto: un fallo del backend no es texto vacío.
    class _BrokenLLM(BaseLLM):
        def chat(self, messages: list[Message]) -> LLMResult:
            raise RuntimeError("backend caído")

        def chat_stream(self, messages: list[Message]) -> Iterator[str]:
            raise RuntimeError("backend caído")

    s = new_session(ChatTarget.HUNT)
    with pytest.raises(RuntimeError, match="backend caído"):
        chat_turn(s, "hola", llm=_BrokenLLM())
    # La sesión no queda ensuciada: el turno fallido no se registra.
    assert s.history == []
