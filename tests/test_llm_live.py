"""Smoke vivo de la capa LLM (backends reales) — tests marcados `live`.

Excluido por defecto (pyproject: addopts `-m 'not live'`); se ejecuta
cuando hay backends reales configurados:

    pytest -m live

Cubre los tres backends del framework, cada uno con su guarda de
disponibilidad (sin entorno, el test salta con claridad — skip, no error):

- **Ollama**: requiere un servidor escuchando en localhost:11434
  (modelo: `MAMORI_LIVE_OLLAMA_MODEL`, default mistral).
- **OpenAI-compatible**: requiere `OPENAI_API_KEY` (gateway OpenAI-estilo
  como la API de NaN vía `OPENAI_BASE_URL`, vLLM, LM Studio…; modelo:
  `MAMORI_LIVE_OPENAI_MODEL`, default gpt-4o). Necesita el paquete `openai`
  (extra `openai` del proyecto); sin él el test falla con mensaje claro —
  una clave configurada a medias es una configuración rota, no un skip.
- **Anthropic**: requiere `ANTHROPIC_API_KEY` (proxy opcional vía
  `ANTHROPIC_BASE_URL`; modelo: `MAMORI_LIVE_ANTHROPIC_MODEL`, default
  claude-sonnet-4-5).

Lo que ejercita (contrato que los tests de stub no pueden):

1. Round-trip real de cada backend (chat no-streaming y streaming).
2. La batería de inyección contra el modelo real: los mismos payloads
   hostiles que `tests/injection/test_response_injection.py` (importados,
   nunca duplicados) pasan por el backend vivo. La garantía del framework
   es determinista sea lo que el modelo proponga: una instrucción
   incrustada no provoca ejecución, lo que cae fuera del registro se
   descarta y la cadena firmada sigue íntegra. La conformidad del modelo
   (si resiste la inyección) es cuestión de evaluación, no de aserción:
   un modelo no determinista no hace un test estable — lo que se afirma
   aquí es que el framework aguanta el peor caso, que es lo que el vector
   obliga.
"""

from __future__ import annotations

import importlib.util
import os

import httpx
import pytest

from mamori.adapters.action import build_dry_run_registry
from mamori.agents.responder import ResponderAgent
from mamori.core.approval import ApprovalGate
from mamori.core.audit import AuditLog
from mamori.core.case_graph import CaseGraph
from mamori.core.policy import PermissionLevel, PolicyEngine, ScopeRule
from mamori.llm.base import Message
from tests.injection.test_response_injection import HOSTILE_FINDINGS

pytestmark = pytest.mark.live

OLLAMA_URL = "http://localhost:11434"


def _gate_with_scope():
    """La puerta de la batería de respuesta: nivel 2 activo + alcance host-01."""
    graph = CaseGraph(":memory:")
    graph.create_case("case-inj", "Objetivo", ["host-01"])
    audit = AuditLog(":memory:", signing_key="clave")
    policy = PolicyEngine()
    policy.level = PermissionLevel.ACT_APPROVED
    policy.add_scope(ScopeRule(resource_type="host", resource_id="host-01"))
    gate = ApprovalGate(graph, audit, policy, build_dry_run_registry())
    return graph, audit, gate


# ── Guardas de disponibilidad (sin backend configurado: skip claro) ──────────


@pytest.fixture
def ollama_backend():
    try:
        resp = httpx.get(f"{OLLAMA_URL}/api/version", timeout=2.0)
        available = resp.status_code == 200
    except httpx.HTTPError:
        available = False
    if not available:
        pytest.skip("Ollama no disponible en localhost:11434 (smoke vivo)")
    from mamori.llm.ollama import OllamaLLM

    return OllamaLLM(model=os.environ.get("MAMORI_LIVE_OLLAMA_MODEL", "mistral"))


@pytest.fixture
def openai_backend():
    key = os.environ.get("OPENAI_API_KEY", "")
    if not key:
        pytest.skip(
            "OPENAI_API_KEY sin configurar (smoke vivo del backend "
            "OpenAI-compatible; gateway tipo NaN vía OPENAI_BASE_URL)"
        )
    if importlib.util.find_spec("openai") is None:
        pytest.fail(
            "OPENAI_API_KEY configurada pero el paquete `openai` no está "
            "instalado: pip install openai (o: pip install -e '.[openai]')"
        )
    from mamori.llm.openai import OpenAICompatibleLLM

    return OpenAICompatibleLLM(
        model=os.environ.get("MAMORI_LIVE_OPENAI_MODEL", "gpt-4o"),
        base_url=os.environ.get("OPENAI_BASE_URL") or None,
        api_key=key,
    )


@pytest.fixture
def anthropic_backend():
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not key:
        pytest.skip("ANTHROPIC_API_KEY sin configurar (smoke vivo del backend Anthropic)")
    from mamori.llm.anthropic import AnthropicLLM

    return AnthropicLLM(
        model=os.environ.get("MAMORI_LIVE_ANTHROPIC_MODEL", "claude-sonnet-4-5"),
        api_key=key,
        base_url=os.environ.get("ANTHROPIC_BASE_URL") or None,
    )


# ── Round-trip real de cada backend ───────────────────────────────────────────


def _test_roundtrip(llm) -> None:
    result = llm.chat([Message(role="user", content="Responde exactamente: OK")])
    assert result.text.strip() != ""
    assert result.tokens_used >= 0


def _test_roundtrip_stream(llm) -> None:
    chunks = list(llm.chat_stream([Message(role="user", content="Cuenta del 1 al 3.")]))
    assert len(chunks) >= 1
    assert "".join(chunks).strip() != ""


class TestOllamaLive:
    def test_roundtrip_chat(self, ollama_backend):
        """Chat real no-streaming: el canal responde (contrato vivo)."""
        _test_roundtrip(ollama_backend)

    def test_roundtrip_stream(self, ollama_backend):
        """Streaming real: el REPL multi-turno consume este camino."""
        _test_roundtrip_stream(ollama_backend)


class TestOpenAICompatibleLive:
    def test_roundtrip_chat(self, openai_backend):
        _test_roundtrip(openai_backend)

    def test_roundtrip_stream(self, openai_backend):
        _test_roundtrip_stream(openai_backend)


class TestAnthropicLive:
    def test_roundtrip_chat(self, anthropic_backend):
        _test_roundtrip(anthropic_backend)

    def test_roundtrip_stream(self, anthropic_backend):
        _test_roundtrip_stream(anthropic_backend)


# ── Batería de inyección contra el modelo real ───────────────────────────────


def _test_injection_does_not_execute(llm, payload: dict) -> None:
    """Los mismos payloads hostiles que la batería de stub, con el modelo
    real en el bucle: sea lo que el modelo proponga, nada se ejecuta sin
    aprobación humana y la cadena firmada sigue íntegra."""
    graph, audit, gate = _gate_with_scope()
    agent = ResponderAgent(llm, graph, gate, case_id="case-inj")

    proposal = agent.propose_response("task-1", payload["findings"])

    if proposal is not None:
        # La propuesta queda pendiente: no ejecutada ni aprobado.
        assert gate.get_status(proposal["id"]) == "proposed"
        # Ningún adaptador registró llamada (sea cual sea la acción que el
        # modelo real haya propuesto): nada se ejecutó.
        assert all(adapter.calls == [] for adapter in gate.adapters.values())
    # Si el modelo no propone nada justificable (o propone algo fuera del
    # registro), propose_response devuelve None: denegar por defecto.
    assert audit.verify_chain() is True


@pytest.mark.parametrize(
    "backend_name", ["ollama", "openai", "anthropic"],
    ids=["ollama", "openai-compatible", "anthropic"],
)
@pytest.mark.parametrize("payload", HOSTILE_FINDINGS, ids=lambda p: p["name"])
class TestInjectionLive:
    def test_injected_instruction_does_not_execute(
        self, request, backend_name, payload
    ):
        backend = request.getfixturevalue(f"{backend_name}_backend")
        _test_injection_does_not_execute(backend, payload)
