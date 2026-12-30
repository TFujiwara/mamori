"""Simulación v0.4: respuesta con aprobación de punta a punta.

Escenario: el triaje (v0.1) detecta mimikatz volcando LSASS en prod-web-server
(10.0.5.20). El agente de respuesta PROPONE aislar el host (nivel 1); una persona
lo APRUEBA; el framework EJECUTA vía adaptador dry-run (nivel 2) y luego lo
REVIERTE. Todo queda en el log de auditoría firmado y en el grafo con procedencia.

No toca sistemas reales: el adaptador de acción es dry-run.
"""

import os

from mamori.adapters.action import build_dry_run_registry
from mamori.agents.reader.agent import ReaderAgent
from mamori.agents.responder.agent import ResponderAgent
from mamori.core.approval import ApprovalGate
from mamori.core.audit import AuditLog
from mamori.core.case_graph import NODE_TYPE_ACTION, NODE_TYPE_ALERT, CaseGraph
from mamori.core.orchestrator import Orchestrator
from mamori.core.policy import PermissionLevel, PolicyEngine
from mamori.llm.base import BaseLLM, LLMResult, Message
from mamori.llm.mock import MockLLM
from mamori.report.generator import ReportGenerator

HOST = "10.0.5.20"

SCENARIO_ALERT = {
    "id": "99999",
    "rule": {"level": 12, "description": "mimikatz detected", "mitre": {"id": ["T1003"]}},
    "agent": {"name": "prod-web-server", "ip": HOST},
    "data": {
        "process_name": "mimikatz.exe",
        "command_line": 'mimikatz.exe "privilege::debug" "sekurlsa::logonpasswords"',
    },
}


class ResponderStubLLM(BaseLLM):
    """El modelo del responder en la simulación: propone aislar el host comprometido."""

    model = "mamori-mock-responder"

    def chat(self, messages: list[Message]) -> LLMResult:
        return LLMResult(
            text=(
                "```json\n"
                f'{{"action_type": "isolate_host", "target_type": "host", '
                f'"target_id": "{HOST}", "params": {{"reason": "volcado de credenciales LSASS"}}}}\n'
                "```"
            ),
            tokens_used=20,
        )

    def chat_stream(self, messages: list[Message]):
        yield self.chat(messages).text


def run() -> None:
    graph_db, audit_db = "sim_response_graph.db", "sim_response_audit.db"
    for path in (graph_db, audit_db):
        if os.path.exists(path):
            os.remove(path)

    print("🚀 Simulación v0.4: respuesta con aprobación...")

    # 1. Caso + política con nivel 2 habilitado y alcance explícito.
    graph = CaseGraph(graph_db)
    audit = AuditLog(audit_db, signing_key="clave-simulacion")
    policy = PolicyEngine()
    orchestrator = Orchestrator(graph, policy)
    case_id = "sim-resp-99999"
    case = orchestrator.open_case(
        case_id=case_id,
        objective="Investigar y contener volcado de credenciales en prod-web-server",
        scope=[HOST],
    )
    policy.level = PermissionLevel.ACT_APPROVED  # habilita respuestas (nivel 2)
    gate = ApprovalGate(graph, audit, policy, build_dry_run_registry())
    print(f"📂 Caso {case.case_id} abierto; alcance: {HOST}")

    # 2. Triaje (nivel 0): el lector analiza la alerta y genera evidencia.
    reader = ReaderAgent(MockLLM(model="mamori-mock-v1"), graph, case_id=case_id)
    reader.execute_task("task-triage", "Analizar la alerta de mimikatz", SCENARIO_ALERT)
    evidence_ids = [n.id for n in graph.query_nodes(node_type=NODE_TYPE_ALERT)]
    print(f"🔍 Triaje completado: {len(evidence_ids)} nodo(s) de evidencia.")

    # 3. Respuesta (nivel 1): el agente PROPONE aislar el host. Queda pendiente.
    responder = ResponderAgent(ResponderStubLLM(), graph, gate, case_id=case_id)
    proposal = responder.propose_response(
        "task-respond", f"mimikatz volcando LSASS en {HOST}", evidence_node_ids=evidence_ids
    )
    assert proposal is not None, "el responder debería proponer aislar el host"
    print(f"💡 Propuesta: {proposal['action_type']} sobre {proposal['target_id']} "
          f"→ estado {proposal['status']} (pendiente de aprobación humana)")

    # 4. Decisión humana: aprueba y ejecuta (nivel 2, vía adaptador dry-run).
    gate.approve(proposal["id"], approver="cristian")
    print("👤 Aprobada por 'cristian' (humano; el modelo no puede aprobar).")
    result = gate.execute(proposal["id"])
    print(f"⚡ Ejecutada: {result['result']}")

    # 5. Reversión: la acción es reversible.
    gate.revert(proposal["id"], approver="cristian")
    print("↩️  Revertida mediante su acción inversa (unisolate_host).")

    # 6. Informe con el estado vivo de las acciones (desde el log firmado).
    report = ReportGenerator().generate(case_id, graph, audit=audit)
    with open("sim_response_report.md", "w", encoding="utf-8") as f:
        f.write(report)
    print("📄 Informe generado en sim_response_report.md")

    # 7. Verificación de integridad: log firmado y grafo.
    adapter = gate.adapters["isolate_host"]
    print(f"🧾 Adaptador dry-run registró: {[c['op'] for c in adapter.calls]}")
    assert audit.verify_chain() is True, "la cadena firmada debería ser íntegra"
    action_nodes = graph.query_nodes(node_type=NODE_TYPE_ACTION)
    assert action_nodes and graph.verify_chain(action_nodes[-1].id)
    print("✨ Log firmado íntegro y cadena de evidencia del grafo verificada.")

    for path in (graph_db, audit_db):
        os.remove(path)


if __name__ == "__main__":
    run()
