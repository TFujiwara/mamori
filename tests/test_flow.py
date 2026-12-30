"""Test de integración: flujo completo de triaje (simulado sin LLM real)."""

import tempfile

from mamori.core.case_graph import NODE_TYPE_CASE, CaseGraph
from mamori.core.orchestrator import Orchestrator
from mamori.core.planner import Planner
from mamori.core.policy import PolicyEngine


def _make_test_graph():
    """Crea un grafo SQLite en disco temporal para pruebas."""
    fd, path = tempfile.mkstemp(suffix=".db")
    import os
    os.close(fd)
    return CaseGraph(path), path


class TestFlow:
    """Prueba del flujo completo sin LLM real."""

    def test_open_case_and_graph(self):
        graph, _ = _make_test_graph()
        policy = PolicyEngine()
        orch = Orchestrator(graph, policy)

        case = orch.open_case(
            case_id="test-001",
            objective="Triaje de alerta de phishing",
            scope=["host-01"],
        )
        assert case.case_id == "test-001"
        assert case.status == "open"

        case_node = graph.get_case("test-001")
        assert case_node is not None
        assert case_node.node_type == NODE_TYPE_CASE

    def test_planner_tasks(self):
        graph, _ = _make_test_graph()
        planner = Planner(graph)
        tasks = planner.plan_from_objective(
            "Triaje de alerta de phishing",
            scope=["host-01"],
        )
        assert len(tasks) == 4
        assert tasks[0].status == "pending"

        first = planner.next_task()
        assert first is not None
        assert first.agent == "reader"
        assert first.description.startswith("Obtener y analizar")

    def test_planner_containment_plan(self):
        """v0.4: el plan de contención pasa por propuesta (nivel 1), nunca
        planifica ejecución directa."""
        graph, _ = _make_test_graph()
        planner = Planner(graph)
        tasks = planner.plan_containment("Contener mimikatz en host-01", scope=["host-01"])
        assert [t.agent for t in tasks] == ["reader", "responder", "reader"]
        respond = next(t for t in tasks if t.agent == "responder")
        assert respond.dependencies == ["task_analyze"]
        # Ninguna tarea es de ejecución: ejecutar exige aprobación humana.
        assert not any("ejecutar" in t.description.lower() for t in tasks)

    def test_policy_denies_write(self):
        policy = PolicyEngine()
        assert policy.check_level(0) is True   # OBSERVE OK
        assert policy.check_level(1) is True   # PROPOSE OK
        assert policy.check_level(2) is False  # ACT no sin cambio de nivel

    def test_audit_chain_integrity(self):
        from mamori.core.audit import AuditLog
        audit = AuditLog(":memory:")
        audit.record("reader", "read_alert", target="alert-123")
        audit.record("reader", "analyze", target="alert-123")
        assert audit.verify_chain() is True

    def test_add_node_and_verify(self):
        graph, _ = _make_test_graph()
        graph.add_node(
            node_type="alert",
            data={"test": True},
            agent="reader",
            tool="wazuh",
            query="select * from alerts",
        )
        # Consultar fresco desde el grafo
        nodes = graph.query_nodes(node_type="alert", agent="reader")
        assert len(nodes) == 1
        assert nodes[0].source_agent == "reader"
        assert graph.verify_chain(nodes[0].id)

    def test_reader_links_evidence_to_case(self):
        from mamori.agents.reader.agent import ReaderAgent
        from mamori.llm.mock import MockLLM

        graph, _ = _make_test_graph()
        graph.create_case("test-002", "Triaje de alerta", ["host-01"])
        reader = ReaderAgent(MockLLM(), graph, case_id="test-002")
        reader.execute_task("task-1", "Obtener y analizar la alerta del SIEM", {"id": "99999"})

        nodes = graph.query_nodes(node_type="alert")
        assert len(nodes) == 1
        related = graph.get_related(nodes[0].id, "evidencia de")
        assert len(related) == 1
        assert related[0].node_type == NODE_TYPE_CASE
        assert graph.verify_chain(nodes[0].id)

    def test_verify_chain_detects_broken_link(self):
        from mamori.core.case_graph import CaseNode

        graph, _ = _make_test_graph()
        graph.create_case("test-003", "Triaje", [])
        graph.add_node("alert", {"a": 1}, agent="reader")
        nodes = graph.query_nodes(node_type="alert")
        assert graph.verify_chain(nodes[0].id)

        # Borrar el eslabón anterior: la cadena deja de estar unida
        with graph.session() as sess:
            sess.query(CaseNode).filter_by(node_type=NODE_TYPE_CASE).delete()
            sess.commit()
        assert graph.verify_chain(nodes[0].id) is False