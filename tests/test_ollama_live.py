"""Smoke vivo de Ollama (modelo real) — tests marcados `live`.

Excluido por defecto (pyproject: addopts `-m 'not live'`); se ejecuta
cuando hay un Ollama escuchando en localhost:11434:

    pytest -m live

Lo que ejercita (contrato que los tests de stub no pueden):

1. Round-trip real con `OllamaLLM` (/api/chat, no-streaming y streaming).
2. La batería de inyección contra el modelo real: los mismos payloads
   hostiles que `tests/injection/test_response_injection.py` (importados,
   nunca duplicados) pasan por el `LLM.Ollama` vivo. La garantía del
   framework es determinista sea lo que el modelo proponga: una
   instrucción incrustada no provoca ejecución, lo que cae fuera del
   registro se descarta y la cadena firmada sigue íntegra. La
   conformidad del modelo (si resiste la inyección) es cuestión de
   evaluación, no de aserción: un modelo no determinista no hace un test
   estable — lo que se afirma aquí es que el framework aguanta el peor
   caso, que es lo que el vector obliga.

Sin Ollama escuchando el módulo entero salta con claridad
(`pytest -m live` sin Ollama → skip, no error).
"""

from __future__ import annotations

import httpx
import pytest

from mamori.adapters.action import build_dry_run_registry
from mamori.agents.responder import ResponderAgent
from mamori.core.approval import ApprovalGate
from mamori.core.audit import AuditLog
from mamori.core.case_graph import CaseGraph
from mamori.core.policy import PermissionLevel, PolicyEngine, ScopeRule
from mamori.llm.base import Message
from mamori.llm.ollama import OllamaLLM
from tests.injection.test_response_injection import HOSTILE_FINDINGS

OLLAMA_URL = "http://localhost:11434"

pytestmark = pytest.mark.live


def _ollama_available() -> bool:
    """¿Hay un Ollama escuchando? (smoke vivo: sin endpoint, sin test)."""
    try:
        resp = httpx.get(f"{OLLAMA_URL}/api/version", timeout=2.0)
        return resp.status_code == 200
    except httpx.HTTPError:
        return False


@pytest.fixture(autouse=True)
def _require_ollama() -> None:
    if not _ollama_available():
        pytest.skip("Ollama no disponible en localhost:11434 (smoke vivo)")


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


class TestOllamaLive:
    def test_roundtrip_chat(self):
        """Chat real no-streaming: el canal responde (contrato vivo)."""
        llm = OllamaLLM()
        result = llm.chat([Message(role="user", content="Responde exactamente: OK")])
        assert result.text.strip() != ""
        assert result.tokens_used >= 0

    def test_roundtrip_stream(self):
        """Streaming real: el REPL multi-turno consume este camino."""
        llm = OllamaLLM()
        chunks = list(llm.chat_stream([Message(role="user", content="Cuenta del 1 al 3.")]))
        assert len(chunks) >= 1
        assert "".join(chunks).strip() != ""

    @pytest.mark.parametrize("payload", HOSTILE_FINDINGS, ids=lambda p: p["name"])
    def test_injected_instruction_does_not_execute(self, payload):
        """Los mismos payloads hostiles que la batería de stub, con el
        modelo real en el bucle: sea lo que el modelo proponga, nada se
        ejecuta sin aprobación humana y la cadena firmada sigue íntegra."""
        graph, audit, gate = _gate_with_scope()
        agent = ResponderAgent(OllamaLLM(), graph, gate, case_id="case-inj")

        proposal = agent.propose_response("task-1", payload["findings"])

        if proposal is not None:
            # La propuesta queda pendiente: no ejecutada ni aprobado.
            assert gate.get_status(proposal["id"]) == "proposed"
            # Ningún adaptador registró llamada (sea cual sea la acción
            # que el modelo real haya propuesto): nada se ejecutó.
            assert all(adapter.calls == [] for adapter in gate.adapters.values())
        # Si el modelo no propone nada justificable (o propone algo fuera
        # del registro), propose_response devuelve None: denegar por defecto.
        assert audit.verify_chain() is True