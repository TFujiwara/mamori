"""Tests de nomenclatura de productos sobre perfiles de permiso (v1.0),
espejo de ``agents/profile_tests.blood``: los cuatro productos caen en tres
perfiles con sus niveles; Watch y Hunt comparten perfil pero no herramientas
con Contain; la VQL de Hunt solo es nivel 0 si es de lectura y acotada;
Contain ejecuta solo por identificador y ningún nombre de producto aprueba.
"""

from __future__ import annotations

import pytest

from mamori.adapters.action.dryrun import build_dry_run_registry
from mamori.agents.products import (
    AgentProduct,
    AgentProfile,
    AgentTool,
    ContainAgent,
    hunt_query_level,
    product_can,
    product_level,
    product_name,
    product_profile,
    product_tools,
    profile_level,
    profile_name,
)
from mamori.core.approval import ApprovalError, ApprovalGate
from mamori.core.audit import AuditLog
from mamori.core.case_graph import CaseGraph
from mamori.core.policy import PermissionLevel, PolicyEngine, ScopeRule


def _gate(tmp_path) -> ApprovalGate:
    """Puerta con alcance explícito (host-01) y nivel 2 activado, con
    adaptadores dry-run: sin efectos sobre sistemas reales."""
    graph = CaseGraph(str(tmp_path / "nodes.db"))
    audit = AuditLog(str(tmp_path / "audit.db"))
    policy = PolicyEngine()
    policy.level = PermissionLevel.ACT_APPROVED
    policy.scope = [ScopeRule(resource_type="host", resource_id="host-01")]
    return ApprovalGate(
        graph=graph,
        audit=audit,
        policy=policy,
        adapters=build_dry_run_registry(),
    )


def _case(gate: ApprovalGate) -> None:
    gate.graph.create_case("case-001", "obj", [])


# ---------------------------------------------------------------------------
# Tabla de productos → perfiles → niveles → nombres
# ---------------------------------------------------------------------------


def test_los_cuatro_productos_caen_en_tres_perfiles_con_sus_niveles():
    assert product_profile(AgentProduct.WATCH) is AgentProfile.READER
    assert product_profile(AgentProduct.HUNT) is AgentProfile.READER
    assert product_profile(AgentProduct.HARDEN) is AgentProfile.ENGINEER
    assert product_profile(AgentProduct.CONTAIN) is AgentProfile.RESPONDER
    # Los permisos los define el perfil, no el nombre del producto.
    assert product_level(AgentProduct.WATCH) is PermissionLevel.OBSERVE
    assert product_level(AgentProduct.HUNT) is PermissionLevel.OBSERVE
    assert product_level(AgentProduct.HARDEN) is PermissionLevel.PROPOSE
    assert product_level(AgentProduct.CONTAIN) is PermissionLevel.ACT_APPROVED
    # Nombres para auditoría e interfaz.
    assert product_name(AgentProduct.WATCH) == "watch"
    assert product_name(AgentProduct.HUNT) == "hunt"
    assert product_name(AgentProduct.HARDEN) == "harden"
    assert product_name(AgentProduct.CONTAIN) == "contain"
    assert profile_name(AgentProfile.READER) == "reader"
    assert profile_name(AgentProfile.ENGINEER) == "engineer"
    assert profile_name(AgentProfile.RESPONDER) == "responder"
    assert profile_level(AgentProfile.READER) is PermissionLevel.OBSERVE


# ---------------------------------------------------------------------------
# Herramientas por producto (denegar por defecto)
# ---------------------------------------------------------------------------


def test_watch_y_hunt_comparten_perfil_pero_no_herramientas_con_contain():
    # Watch: leer telemetría cruda y agrupar alertas; nada que actúe.
    assert product_can(AgentProduct.WATCH, AgentTool.READ_TELEMETRY)
    assert product_can(AgentProduct.WATCH, AgentTool.GROUP_ALERTS)
    assert not product_can(AgentProduct.WATCH, AgentTool.EXECUTE_APPROVED)
    assert not product_can(AgentProduct.WATCH, AgentTool.DRAFT_RULES)
    assert not product_can(AgentProduct.WATCH, AgentTool.INVESTIGATE)
    # Hunt: investigar con consultas de lectura; nada que actúe.
    assert product_can(AgentProduct.HUNT, AgentTool.READ_TELEMETRY)
    assert product_can(AgentProduct.HUNT, AgentTool.INVESTIGATE)
    assert not product_can(AgentProduct.HUNT, AgentTool.EXECUTE_APPROVED)
    assert not product_can(AgentProduct.HUNT, AgentTool.DRAFT_RULES)
    assert not product_can(AgentProduct.HUNT, AgentTool.GROUP_ALERTS)
    # Contain: solo la acción aprobada con su identificador.
    assert product_can(AgentProduct.CONTAIN, AgentTool.EXECUTE_APPROVED)
    assert not product_can(AgentProduct.CONTAIN, AgentTool.READ_TELEMETRY)
    assert not product_can(AgentProduct.CONTAIN, AgentTool.GROUP_ALERTS)
    assert not product_can(AgentProduct.CONTAIN, AgentTool.INVESTIGATE)
    assert not product_can(AgentProduct.CONTAIN, AgentTool.DRAFT_RULES)
    # Denegar por defecto: herramientas que no existen para el producto.
    assert len(product_tools(AgentProduct.CONTAIN)) == 1


def test_harden_redacta_pero_no_ve_telemetria_cruda_ni_ejecuta():
    assert product_can(AgentProduct.HARDEN, AgentTool.DRAFT_RULES)
    assert not product_can(AgentProduct.HARDEN, AgentTool.READ_TELEMETRY)
    assert not product_can(AgentProduct.HARDEN, AgentTool.EXECUTE_APPROVED)
    assert not product_can(AgentProduct.HARDEN, AgentTool.INVESTIGATE)


# ---------------------------------------------------------------------------
# hunt_query_level: solo lectura Y acotada es nivel 0
# ---------------------------------------------------------------------------

_SCOPE = [ScopeRule(resource_type="host", resource_id="host-01")]


def test_hunt_vql_de_lectura_acotada_es_nivel_0():
    vql = "SELECT client_id, command_line FROM pslist() WHERE client_id = 'host-01'"
    assert hunt_query_level(vql, _SCOPE) is PermissionLevel.OBSERVE


def test_hunt_vql_con_efectos_sube_a_nivel_2():
    # hunt() toca el endpoint: ya no es nivel 0, exige aprobación.
    vql = "SELECT * FROM hunt(artifacts='x')"
    assert hunt_query_level(vql, _SCOPE) is PermissionLevel.ACT_APPROVED


def test_hunt_sin_alcance_explicito_es_nivel_2():
    # Denegar por defecto: una consulta sin alcance explícito no está
    # acotada — puede tocar cualquier endpoint.
    vql = "SELECT client_id, command_line FROM pslist()"
    assert hunt_query_level(vql, []) is PermissionLevel.ACT_APPROVED


def test_hunt_consulta_fuera_del_alcance_es_nivel_2():
    # Lee a host-02, que no está en el alcance del caso.
    vql = "SELECT client_id, command_line FROM pslist() WHERE client_id = 'host-02'"
    assert hunt_query_level(vql, _SCOPE) is PermissionLevel.ACT_APPROVED


# ---------------------------------------------------------------------------
# Contain: solo por identificador, nunca texto libre
# ---------------------------------------------------------------------------


def test_contain_rechaza_id_vacio(tmp_path):
    gate = _gate(tmp_path)
    _case(gate)
    with pytest.raises(ApprovalError):
        ContainAgent(gate).run("   ")


def test_contain_ejecuta_la_accion_aprobada_solo_por_identificador(tmp_path):
    gate = _gate(tmp_path)
    _case(gate)
    propuesta = gate.propose(
        case_id="case-001",
        action_type="isolate_host",
        target_type="host",
        target_id="host-01",
    )
    gate.approve(propuesta["id"], "ana")
    # Contain no ve texto libre: solo el identificador de la acción aprobada.
    # Ejecuta y deja el rastro en la auditoría.
    resultado = ContainAgent(gate).run(propuesta["id"])
    assert resultado["status"] == "executed"
    assert resultado["result"]["status"] == "simulated"
    assert gate.audit.verify_chain() is True


# ---------------------------------------------------------------------------
# Ningún nombre de producto puede aprobar (ni los históricos)
# ---------------------------------------------------------------------------


def test_ningun_nombre_de_producto_puede_aprobar(tmp_path):
    gate = _gate(tmp_path)
    _case(gate)
    propuesta = gate.propose(
        case_id="case-001",
        action_type="isolate_host",
        target_type="host",
        target_id="host-01",
    )
    # Defensa en profundidad: la lista prohibida cubre productos, agentes y
    # modelos; un humano identificado sí puede.
    for prohibido in ("watch", "hunt", "harden", "contain", "reader", "responder"):
        with pytest.raises(PermissionError):
            gate.approve(propuesta["id"], prohibido)
    resultado = gate.approve(propuesta["id"], "ana")
    assert resultado["status"] == "approved"
    assert resultado["approver"] == "ana"