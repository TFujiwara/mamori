"""Tests del agente de prevención: fusión determinista del scope, parseo del
informe y propuestas al ApprovalGate. LLM con informes JSON de prueba:
deterministas, sin red."""

from __future__ import annotations

import json
from typing import Any

import pytest

from mamori.adapters.action import build_dry_run_registry
from mamori.adapters.opensearch import OpenSearchConfig
from mamori.adapters.wazuh import WazuhAgent, WazuhConfig, WazuhRequestError
from mamori.agents.prevention import (
    Countermeasure,
    PreventionAgent,
    ScopeError,
    ScopeSourceConfig,
    countermeasure_findings,
    parse_prevention,
    render_scope_facts,
    scope_snapshot,
    snapshot_from_agents,
)
from mamori.core.approval import ApprovalGate
from mamori.core.audit import AuditLog
from mamori.core.case_graph import CaseGraph
from mamori.core.policy import PermissionLevel, PolicyEngine, ScopeRule
from mamori.llm.base import BaseLLM, LLMResult, Message
from mamori.telemetry import AgentAsset, PackageEvent, TelemetryConfig

# ---------------------------------------------------------------------------
# Informes de prueba (espejo de las constantes de prevention_tests.blood)
# ---------------------------------------------------------------------------

# Informe completo del modelo (las cinco secciones, con una contramedida
# registrada, un honeypot y una sonda con ip/mac null).
PREVENTION_FULL = """
```json
{
  "findings": [{"asset": "prod-web", "vulnerability": "openssl desactualizado", "severity": "high", "evidence": "agente 001 reporta os.version 22.04"}],
  "escalation_paths": [{"technique": "T1068", "from_point": "usuario root en prod-web", "to_point": "control del host", "severity": "critical", "evidence": "usuario=root sin MFA"}],
  "countermeasures": [{"title": "Bloquear IP de ataque", "action_type": "block_indicator", "target_id": "10.0.0.66", "params": {"reason": "indicador activo"}, "reasoning": "la IP ataca prod-web"}],
  "honeypots": [{"name": "share-canario", "kind": "share", "placement": "segmento admin", "lure": "credenciales de admin falsas", "telemetry_out": "accesos al share al SIEM", "detection": "cualquier acceso autenticado es interaccion"}],
  "probes": [{"name": "sonda-admin-01", "target": "prod-web", "agent_name": "sonda-admin-01", "ip": null, "mac": null, "group": "sondas", "provides": "trafico del segmento admin"}]
}
```
"""

# Informe con una contramedida fuera del registro (deploy_honeypot no existe
# como acción: se descarta con motivo).
PREVENTION_OUT_OF_REGISTRY = """
```json
{
  "findings": [],
  "escalation_paths": [],
  "countermeasures": [{"title": "Desplegar honeypot", "action_type": "deploy_honeypot", "target_id": "prod-web", "reasoning": "mejorar la deteccion"}],
  "honeypots": [],
  "probes": []
}
```
"""

# Informe limpio sin nada aplicable (todas las secciones vacías).
PREVENTION_EMPTY = """
```json
{
  "findings": [],
  "escalation_paths": [],
  "countermeasures": [],
  "honeypots": [],
  "probes": []
}
```
"""


# ---------------------------------------------------------------------------
# Andamiaje
# ---------------------------------------------------------------------------


class _FixedLLM(BaseLLM):
    """LLM de prueba con respuesta fija (espejo de LLM.Fixed de Blood)."""

    def __init__(self, reply: str):
        self.reply = reply
        self.model = "stub-prevention"

    def chat(self, messages: list[Message]) -> LLMResult:
        return LLMResult(text=self.reply, tokens_used=10)

    def chat_stream(self, messages: list[Message]):
        yield self.reply


def _prevention_gate() -> ApprovalGate:
    """Puerta con nivel ActApproved y alcance indicator/10.0.0.66 (como la
    suite del Responder), con el caso ya creado."""
    graph = CaseGraph(":memory:")
    graph.create_case("case-p", "Objetivo de prueba", [])
    audit = AuditLog(":memory:")
    policy = PolicyEngine()
    policy.level = PermissionLevel.ACT_APPROVED
    policy.add_scope(ScopeRule(resource_type="indicator", resource_id="10.0.0.66"))
    return ApprovalGate(graph, audit, policy, build_dry_run_registry())


def _wazuh_agent(
    user: str | None = None,
    ip: str | None = None,
    mac: str | None = None,
    os_name: str | None = None,
    os_version: str | None = None,
) -> WazuhAgent:
    """Agente Wazuh de prueba (001 · prod-web · active; identity según el
    test)."""
    return WazuhAgent(
        id="001",
        name="prod-web",
        status="active",
        user=user,
        ip=ip,
        mac=mac,
        os_name=os_name,
        os_version=os_version,
    )


# ---------------------------------------------------------------------------
# Snapshot del scope
# ---------------------------------------------------------------------------


def test_snapshot_fusiona_manager_y_telemetria_sin_inventar() -> None:
    # El manager trae ip y so; NO trae usuario ni mac (los trae la telemetría).
    agents = [_wazuh_agent(ip="10.0.0.5", os_name="Ubuntu", os_version="22.04")]
    assets = [
        AgentAsset(
            agent_id="001",
            hostname="prod-web",
            user="root",
            # El asset reporta otra IP: el manager manda en lo que reporta.
            ip="10.9.9.9",
            mac="aa:bb:cc:dd:ee:ff",
        ),
        # Asset que no identifica un agente del manager: se descarta.
        AgentAsset(agent_id="999", user="fantasma"),
    ]
    packages = [
        PackageEvent(
            agent_id="001",
            action="install",
            name="nginx",
            version="1.24",
            timestamp="2026-01-02T00:00:00Z",
        ),
        # Evento de software de agente inexistente: se descarta.
        PackageEvent(agent_id="888", action="download", name="x"),
    ]
    snap = snapshot_from_agents(agents, assets, packages)
    assert len(snap.endpoints) == 1
    ep = snap.endpoints[0]
    assert ep.agent_id == "001"
    assert ep.name == "prod-web"
    assert ep.status == "active"
    # La telemetría completa los huecos del manager...
    assert ep.user == "root"
    assert ep.mac == "aa:bb:cc:dd:ee:ff"
    # ...y el manager manda en lo que ya reporta (no lo pisa).
    assert ep.ip == "10.0.0.5"
    assert ep.os_name == "Ubuntu"
    assert ep.os_version == "22.04"
    # Eventos atribuidos (el de 888 se descartó).
    assert len(ep.packages) == 1
    assert ep.packages[0].action == "install"
    assert ep.packages[0].name == "nginx"


def test_lo_que_ninguna_fuente_reporta_queda_ausente() -> None:
    # Agent sin identidad reportada y sin telemetría que lo complete.
    agents = [_wazuh_agent()]
    snap = snapshot_from_agents(agents, [], [])
    assert len(snap.endpoints) == 1
    ep = snap.endpoints[0]
    assert ep.user is None
    assert ep.ip is None
    assert ep.mac is None
    assert ep.os_name is None
    assert ep.os_version is None
    assert len(ep.packages) == 0


def test_render_scope_facts_marca_ausencias_con_none_y_cita_software() -> None:
    agents = [_wazuh_agent()]
    packages = [
        PackageEvent(
            agent_id="001",
            action="install",
            name="nginx",
            version="1.24",
            timestamp="2026-01-02T00:00:00Z",
        )
    ]
    snap = snapshot_from_agents(agents, [], packages)
    rendered = render_scope_facts(snap)
    # Identidad y estado citados; ausencias marcadas (nunca inventadas).
    assert "agente 001" in rendered
    assert "prod-web" in rendered
    assert "estado=active" in rendered
    assert "usuario=<none>" in rendered
    assert "ip=<none>" in rendered
    assert "mac=<none>" in rendered
    # Ciclo de software con versión y marca temporal.
    assert "install nginx 1.24" in rendered
    assert "@2026-01-02T00:00:00Z" in rendered
    # Scope vacío: ausencia honesta, no un error.
    empty = render_scope_facts(snapshot_from_agents([], [], []))
    assert "no reporta endpoints" in empty


# ---------------------------------------------------------------------------
# Parseo del informe
# ---------------------------------------------------------------------------


def test_parse_prevention_tipa_el_informe_completo_y_niega_la_basura() -> None:
    report = parse_prevention(PREVENTION_FULL)
    assert report is not None
    # findings
    assert len(report.findings) == 1
    assert report.findings[0].asset == "prod-web"
    assert report.findings[0].vulnerability == "openssl desactualizado"
    assert report.findings[0].severity == "high"
    # escalation_paths
    assert len(report.escalation_paths) == 1
    assert report.escalation_paths[0].technique == "T1068"
    assert report.escalation_paths[0].from_point == "usuario root en prod-web"
    # countermeasures (target_type ausente → vacío; params crudo)
    assert len(report.countermeasures) == 1
    cm = report.countermeasures[0]
    assert cm.title == "Bloquear IP de ataque"
    assert cm.action_type == "block_indicator"
    assert cm.target_type == ""
    assert cm.target_id == "10.0.0.66"
    assert cm.params is not None
    assert json.loads(cm.params)["reason"] == "indicador activo"
    # honeypots
    assert len(report.honeypots) == 1
    assert report.honeypots[0].name == "share-canario"
    assert report.honeypots[0].kind == "share"
    # probes (ip/mac null → None; group presente)
    assert len(report.probes) == 1
    probe = report.probes[0]
    assert probe.name == "sonda-admin-01"
    assert probe.target == "prod-web"
    assert probe.ip is None
    assert probe.mac is None
    assert probe.group == "sondas"
    # Denegar por defecto: basura y segundo objeto son None.
    assert parse_prevention("basura sin json") is None
    assert parse_prevention('{"findings": []} {"countermeasures": []}') is None
    # Categorías ausentes: secciones vacías (el modelo no propuso nada).
    partial = parse_prevention('{"findings": []}')
    assert partial is not None
    assert len(partial.findings) == 0
    assert len(partial.countermeasures) == 0
    assert len(partial.honeypots) == 0
    assert len(partial.probes) == 0


# ---------------------------------------------------------------------------
# Propuestas al ApprovalGate
# ---------------------------------------------------------------------------


def test_contramedida_registrada_queda_pendiente() -> None:
    gate = _prevention_gate()
    agent = PreventionAgent(llm=_FixedLLM(PREVENTION_FULL), gate=gate, case_id="case-p")
    outcome = agent.propose_prevention("hechos del scope de prueba")
    assert outcome is not None
    # Una contramedida válida → propuesta pendiente en la puerta.
    assert len(outcome.proposals) == 1
    assert len(outcome.rejected) == 0
    # El informe tipado viaja también (análisis, nunca ejecutado).
    assert len(outcome.report.findings) == 1
    assert len(outcome.report.honeypots) == 1
    assert len(outcome.report.probes) == 1
    node = outcome.proposals[0]
    # Pendiente: el agente NO la ejecuta ni la aprueba (estructural).
    assert gate.get_status(node["id"]) == "proposed"
    assert node["action_type"] == "block_indicator"
    # target_type ausente en el JSON → el del registro (denegar por defecto
    # con el registro, no con lo que el modelo dijera).
    assert node["target_type"] == "indicator"
    assert node["target_id"] == "10.0.0.66"
    assert node["status"] == "proposed"


def test_accion_fuera_del_registro_se_descarta_con_motivo() -> None:
    gate = _prevention_gate()
    agent = PreventionAgent(
        llm=_FixedLLM(PREVENTION_OUT_OF_REGISTRY), gate=gate, case_id="case-p"
    )
    outcome = agent.propose_prevention("hechos")
    assert outcome is not None
    # deploy_honeypot no está en el registro: no llega a la bandeja, pero el
    # motivo queda (transparencia, no silencio).
    assert len(outcome.proposals) == 0
    assert len(outcome.rejected) == 1
    assert "fuera del registro" in outcome.rejected[0]


def test_informe_sin_nada_aplicable_es_some_con_secciones_vacias() -> None:
    gate = _prevention_gate()
    agent = PreventionAgent(llm=_FixedLLM(PREVENTION_EMPTY), gate=gate, case_id="case-p")
    outcome = agent.propose_prevention("telemetría limpia")
    assert outcome is not None
    assert len(outcome.proposals) == 0
    assert len(outcome.rejected) == 0
    assert len(outcome.report.findings) == 0
    assert len(outcome.report.escalation_paths) == 0
    assert len(outcome.report.countermeasures) == 0
    assert len(outcome.report.honeypots) == 0
    assert len(outcome.report.probes) == 0


def test_json_ilegible_del_modelo_es_none() -> None:
    gate = _prevention_gate()
    agent = PreventionAgent(llm=_FixedLLM("no contesté JSON"), gate=gate, case_id="case-p")
    outcome = agent.propose_prevention("hechos")
    # Denegar por defecto: nunca un informe parcial.
    assert outcome is None


# ---------------------------------------------------------------------------
# Encadenable con el drafting Sigma/YARA
# ---------------------------------------------------------------------------


def test_countermeasure_findings_renderiza_para_el_drafting() -> None:
    cms = [
        Countermeasure(
            title="Bloquear IP de ataque",
            action_type="block_indicator",
            target_type="indicator",
            target_id="10.0.0.66",
            params=None,
            reasoning="la IP ataca prod-web",
        )
    ]
    text = countermeasure_findings(cms)
    assert "Bloquear IP de ataque" in text
    assert "block_indicator" in text
    assert "indicator/10.0.0.66" in text
    assert "pendientes de aprobación humana" in text
    # Sin contramedidas: ausencia honesta.
    empty = countermeasure_findings([])
    assert "ninguna contramedida" in empty


# ---------------------------------------------------------------------------
# Fuente del scope (capa de producción)
# ---------------------------------------------------------------------------


def _scope_cfg(host: str = "wazuh.local", base: str = "http://opensearch.local:9200") -> ScopeSourceConfig:
    return ScopeSourceConfig(
        wazuh=WazuhConfig(host=host, port=55_000, user="mamori", password=""),
        telemetry=TelemetryConfig(
            store=OpenSearchConfig(base=base),
            assets_index="assets-test",
            packages_index="packages-test",
        ),
    )


def test_scope_snapshot_mapea_fallos_de_red_a_scope_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mamori.adapters.wazuh import client as wazuh_client

    # Sin red: cualquier request falla (Transport) — la capa lo mapea a
    # ScopeError, nunca un scope parcial.
    def _sin_red(*_args: Any, **_kwargs: Any) -> Any:
        raise WazuhRequestError("sin red contra el manager")

    monkeypatch.setattr(wazuh_client, "_send", _sin_red)
    with pytest.raises(ScopeError):
        scope_snapshot(_scope_cfg())


def test_scope_snapshot_sin_configuracion_es_scope_error() -> None:
    # Denegar por defecto: sin manager/indexer configurados no hay scope que
    # analizar — nunca un snapshot vacío que parezca completo.
    with pytest.raises(ScopeError):
        scope_snapshot(_scope_cfg(host=""))
    with pytest.raises(ScopeError):
        scope_snapshot(_scope_cfg(base=""))
