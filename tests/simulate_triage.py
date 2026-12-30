import asyncio
import os
from unittest.mock import MagicMock

from mamori.adapters.cliente import WazuhAdapter
from mamori.agents.reader.agent import ReaderAgent
from mamori.core.case_graph import CaseGraph
from mamori.core.orchestrator import Orchestrator
from mamori.core.planner import Planner
from mamori.core.policy import PolicyEngine
from mamori.llm.mock import MockLLM
from mamori.report.generator import ReportGenerator

# ── ESCENARIO DE ATAQUE (Simulando respuesta de Wazuh) ─────────────────────

SCENARIO_ALERT = {
    "id": "99999",
    "rule": {
        "level": 12,
        "description": "Suspicious process execution: mimikatz detected",
        "mitre": {"id": ["T1003"], "parent": ["T1003.001"]},
    },
    "agent": {
        "id": "001",
        "name": "prod-web-server",
        "ip": "10.0.5.20",
    },
    "data": {
        "process_name": "mimikatz.exe",
        "command_line": "mimikatz.exe \"privilege::debug\" \"sekurlsa::logonpasswords\"",
        "user": "administrator",
    },
}


async def run_simulation():
    print("🚀 Iniciando simulación de triaje de Mamori v0.1...")
    
    # 1. Preparación del entorno
    db_path = "sim_mamori.db"
    if os.path.exists(db_path):
        os.remove(db_path)
        
    graph = CaseGraph(db_path)
    policy = PolicyEngine()
    orchestrator = Orchestrator(graph, policy)
    llm = MockLLM(model="mamori-mock-v1")
    
    # 2. Mock del adaptador Wazuh
    # No queremos que intente hacer peticiones HTTP reales.
    mock_adapter = MagicMock(spec=WazuhAdapter)
    mock_adapter.get_alert.return_value = SCENARIO_ALERT
    print("✅ Adaptador de Wazuh mockeado con alerta de Mimikatz.")

    # 3. Apertura del Caso
    case_id = f"sim-{SCENARIO_ALERT['id']}"
    case = orchestrator.open_case(
        case_id=case_id,
        objective="Investigar alerta de proceso sospechoso en servidor web",
        scope=["10.0.5.20"]
    )
    print(f"📂 Caso abierto: {case.case_id}")

    # 4. Planificación
    planner = Planner(graph)
    tasks = planner.plan_from_objective(case.objective, case.scope)
    print(f"📋 Plan generado: {len(tasks)} tareas.")

    # 5. Ejecución del Agente Lector
    reader = ReaderAgent(llm, graph, case_id=case_id)
    
    for task in tasks:
        if task.status != "pending":
            continue
            
        print(f"  ▶ Ejecutando tarea: {task.description}")
        
        # Simulamos que el adaptador devuelve los datos de la alerta
        adapter_data = SCENARIO_ALERT
        
        # Ejecutamos la tarea (el agente procesará los datos con el MockLLM)
        result_text = reader.execute_task(task.id, task.description, adapter_data)
        
        # Marcamos tarea como completada
        planner.complete_task(task.id, result=result_text)
        
        if not orchestrator.check_limits(case):
            print("  ⚠️  Límite alcanzado.")
            break

    # 6. Generación del Informe
    print("📊 Generando informe final...")
    report_gen = ReportGenerator()
    report_content = report_gen.generate(case_id, graph)
    
    report_path = "sim_report.md"
    # Script standalone (asyncio.run): el I/O bloqueante aquí es intencionado.
    with open(report_path, "w", encoding="utf-8") as f:  # noqa: ASYNC230
        f.write(report_content)
    
    print(f"✅ ¡Simulación completada! Informe generado en: {report_path}")
    
    # 7. Verificación de integridad
    print("🔍 Verificando integridad del grafo...")
    # Para verificar, necesitamos buscar nodos que se hayan creado
    nodes = graph.query_nodes()
    if nodes:
        last_node = nodes[-1]
        if graph.verify_chain(last_node.id):
            print("✨ La cadena de evidencia es íntegra.")
        else:
            print("❌ ¡ERROR! La cadena de evidencia está corrupta.")
    
    # Limpieza
    if os.path.exists(db_path):
        os.remove(db_path)

if __name__ == "__main__":
    asyncio.run(run_simulation())
