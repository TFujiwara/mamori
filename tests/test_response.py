"""Tests de la respuesta con aprobación (v0.4, nivel 2).

Cubre el ciclo completo proponer → aprobar → ejecutar → revertir, los guards
de política (nivel, alcance, ritmo), la exclusión del modelo como aprobador y
la firma del log de auditoría.
"""

from __future__ import annotations

import pytest

from mamori.adapters.action import build_dry_run_registry
from mamori.agents.responder import ResponderAgent
from mamori.core.action import (
    ACTION_REGISTRY,
    all_external_specs,
    all_honeypot_specs,
    all_registration_specs,
    get_external_spec,
    get_gate_spec,
    get_honeypot_spec,
    get_registration_spec,
    is_action_reversible,
    is_external_reversible,
    is_honeypot_reversible,
    is_known_external,
    is_known_honeypot,
    is_known_registration,
    is_registration_reversible,
    is_reversible,
)
from mamori.core.approval import ApprovalError, ApprovalGate
from mamori.core.audit import AuditLog
from mamori.core.case_graph import NODE_TYPE_ACTION, CaseGraph
from mamori.core.policy import PermissionLevel, PolicyEngine, RateLimit, ScopeRule
from mamori.llm.base import BaseLLM, LLMResult, Message

# ── Andamiaje ─────────────────────────────────────────────────────────────────


def _stack(level: int = PermissionLevel.PROPOSE, scope=None, rate=None, signed=False):
    graph = CaseGraph(":memory:")
    graph.create_case("case-r", "Objetivo de prueba", ["host-01"])
    audit = AuditLog(":memory:", signing_key="clave-demo" if signed else None)
    policy = PolicyEngine()
    policy.level = PermissionLevel(level)
    targets = scope if scope is not None else ["host-01"]
    for s in targets:
        policy.add_scope(ScopeRule(resource_type="host", resource_id=s))
    if rate:
        policy.rate_limits = rate
    gate = ApprovalGate(graph, audit, policy, build_dry_run_registry())
    return graph, audit, policy, gate


def _propose(gate, action_type="isolate_host", target_id="host-01", target_type="host"):
    return gate.propose(
        case_id="case-r",
        action_type=action_type,
        target_type=target_type,
        target_id=target_id,
        params={"reason": "test"},
    )


class _StubActionAdapter:
    """Stub de adaptador de acción (espejo de ActionAdapter.Stub de Blood):
    conoce los tipos del registro de inventario y responde sin efectos."""

    def __init__(self, action_type: str):
        self.action_type = action_type
        self.calls: list[str] = []

    @property
    def reversible(self) -> bool:
        return True

    def execute(self, target, params=None):
        self.calls.append("execute")
        return {"stub": "ok"}

    def reverse(self, target, params=None):
        self.calls.append("reverse")
        return {"stub": "ok"}


# ── Registro de acciones ───────────────────────────────────────────────────────


class TestRegistry:
    def test_every_action_is_reversible(self):
        for action_type in ACTION_REGISTRY:
            assert is_reversible(action_type), f"{action_type} debe ser reversible"

    def test_inverse_is_mutual(self):
        for action_type, spec in ACTION_REGISTRY.items():
            inverse = ACTION_REGISTRY[spec.inverse_type]
            assert inverse.inverse_type == action_type

    def test_unknown_action_is_not_reversible(self):
        assert not is_reversible("borrar_todo")

    def test_agent_actions_declare_params_contract(self):
        # block/disable se ejecutan vía active-response sobre un agente Wazuh:
        # el registro lleva el contrato de params (el prompt del proponente lo
        # guía; el adaptador lo coerciona al ejecutar — mismo dato).
        agent_actions = (
            "block_indicator",
            "unblock_indicator",
            "disable_account",
            "enable_account",
        )
        for action_type in agent_actions:
            spec = ACTION_REGISTRY[action_type]
            assert spec.params_hint, f"{action_type} debe llevar contrato"
            assert "agent" in spec.params_hint
        # isolate/yara: el objetivo ya es el agente (o los topes del escaneo);
        # sin params adicional que exigir.
        assert not ACTION_REGISTRY["isolate_host"].params_hint
        assert not ACTION_REGISTRY["yara_scan"].params_hint

    # -- Registro de inventario (segundo registro explícito) ----------------

    def test_inventory_registry_denies_by_default(self):
        assert is_known_registration("register_probe")
        assert is_known_registration("unregister_probe")
        # Fuera del registro de inventario: ni contención ni inventado.
        assert not is_known_registration("isolate_host")
        assert not is_known_registration("delete_everything")
        assert not is_known_registration("")
        assert get_registration_spec("delete_everything") is None

    def test_mutual_symmetry_in_the_inventory_registry(self):
        # registrar ↔ desregistrar: la inversa existe y apunta de vuelta.
        assert is_registration_reversible("register_probe")
        assert is_registration_reversible("unregister_probe")
        # La contención no es reversible por el registro de inventario.
        assert not is_registration_reversible("isolate_host")
        assert not is_registration_reversible("delete_everything")
        assert len(all_registration_specs()) == 2

    # -- Registro de honeypots (cuarto registro explícito) -------------------

    def test_honeypot_registry_denies_by_default(self):
        assert is_known_honeypot("honeypot_deploy")
        assert is_known_honeypot("honeypot_retire")
        # Fuera del registro de honeypots: ni contención, ni inventario, ni
        # inventado.
        assert not is_known_honeypot("isolate_host")
        assert not is_known_honeypot("register_probe")
        assert not is_known_honeypot("delete_everything")
        assert get_honeypot_spec("delete_everything") is None

    def test_mutual_symmetry_in_the_honeypot_registry(self):
        # desplegar ↔ retirar: la inversa existe y apunta de vuelta.
        assert is_honeypot_reversible("honeypot_deploy")
        assert is_honeypot_reversible("honeypot_retire")
        # La contención no es reversible por el registro de honeypots.
        assert not is_honeypot_reversible("isolate_host")
        assert not is_honeypot_reversible("delete_everything")
        assert len(all_honeypot_specs()) == 2

    def test_honeypot_actions_declare_params_contract(self):
        # El nombre viaja como argumento AR: el registro lleva el contrato de
        # params (la guía del prompt y la coerción del adaptador son el mismo
        # dato).
        for action_type in ("honeypot_deploy", "honeypot_retire"):
            spec = get_honeypot_spec(action_type)
            assert spec is not None
            assert spec.params_hint, f"{action_type} debe llevar contrato"
            assert "name" in spec.params_hint

    def test_get_gate_spec_unifies_the_four_tables_without_mixing_them(self):
        # Contención: resuelve desde el registro de contención.
        spec = get_gate_spec("isolate_host")
        assert spec is not None
        assert spec.inverse_type == "unisolate_host"
        assert spec.target_type == "host"
        # Inventario: resuelve desde el registro de inventario.
        registration = get_gate_spec("register_probe")
        assert registration is not None
        assert registration.inverse_type == "unregister_probe"
        assert registration.target_type == "probe"
        # Externo: resuelve desde el registro de respuesta externa.
        external = get_gate_spec("darktrace_block_traffic")
        assert external is not None
        assert external.action_type == "darktrace_block_traffic"
        assert external.target_type == "device"
        assert external.inverse_type == ""
        # Honeypots: resuelve desde el registro de honeypots.
        honeypot = get_gate_spec("honeypot_deploy")
        assert honeypot is not None
        assert honeypot.action_type == "honeypot_deploy"
        assert honeypot.target_type == "host"
        assert honeypot.inverse_type == "honeypot_retire"
        # Fuera de las cuatro tablas: None (denegar por defecto).
        assert get_gate_spec("delete_everything") is None
        assert get_gate_spec("") is None

    def test_external_registry_declares_reversibility_by_type(self):
        # darktrace_block_traffic: no reversible a declaración — las acciones
        # manuales de Antigena expiran por duración y retirarla antes exige el
        # codeid (que solo existe tras ejecutar): revert se deniega tipado y
        # el desbloqueo es manual en el panel (decisión humana documentada).
        block = get_external_spec("darktrace_block_traffic")
        assert block is not None
        assert not block.reversible
        assert block.inverse_type == ""
        assert block.target_type == "device"
        # tag ↔ untag: simetría mutua (misma disciplina que contención e
        # inventario).
        tag = get_external_spec("darktrace_tag_device")
        assert tag is not None
        assert tag.reversible
        assert tag.inverse_type == "darktrace_untag_device"
        untag = get_external_spec("darktrace_untag_device")
        assert untag is not None
        assert untag.reversible
        assert untag.inverse_type == "darktrace_tag_device"
        # Desconocidos: denegar por defecto; los de contención no son externos.
        assert not is_known_external("delete_everything")
        assert not is_known_external("isolate_host")
        assert not is_known_external("")

    def test_is_external_reversible_requires_declaration_and_mutual_symmetry(self):
        assert is_external_reversible("darktrace_tag_device")
        assert is_external_reversible("darktrace_untag_device")
        # Declarada no reversible: ninguna simetría la rescata.
        assert not is_external_reversible("darktrace_block_traffic")
        assert not is_external_reversible("delete_everything")
        # Lectura unificada de reversibilidad en las cuatro tablas.
        assert is_action_reversible("isolate_host")
        assert is_action_reversible("register_probe")
        assert is_action_reversible("darktrace_tag_device")
        assert is_action_reversible("honeypot_deploy")
        assert not is_action_reversible("darktrace_block_traffic")

    def test_external_registry_is_complete_in_declaration_order(self):
        # Registro externo completo, en orden de declaración.
        all_specs = all_external_specs()
        assert len(all_specs) == 3
        assert all_specs[0].action_type == "darktrace_block_traffic"
        assert all_specs[1].action_type == "darktrace_tag_device"
        assert all_specs[2].action_type == "darktrace_untag_device"


# ── Ciclo de vida ──────────────────────────────────────────────────────────────


class TestLifecycle:
    def test_propose_starts_pending(self):
        _, _, _, gate = _stack()
        proposal = _propose(gate)
        assert proposal["status"] == "proposed"
        assert proposal["action_type"] == "isolate_host"
        assert gate.get_status(proposal["id"]) == "proposed"

    def test_full_flow_propose_approve_execute_revert(self):
        _, audit, _, gate = _stack(level=PermissionLevel.ACT_APPROVED)
        proposal = _propose(gate)

        gate.approve(proposal["id"], approver="cristian")
        assert gate.get_status(proposal["id"]) == "approved"

        result = gate.execute(proposal["id"])
        assert result["status"] == "executed"
        assert gate.get_status(proposal["id"]) == "executed"

        gate.revert(proposal["id"], approver="cristian")
        assert gate.get_status(proposal["id"]) == "reverted"

        # El adaptador dry-run registró ejecutar y revertir.
        adapter = gate.adapters["isolate_host"]
        assert [c["op"] for c in adapter.calls] == ["execute", "reverse"]
        assert audit.verify_chain() is True

    def test_cannot_execute_before_approval(self):
        _, _, _, gate = _stack(level=PermissionLevel.ACT_APPROVED)
        proposal = _propose(gate)
        with pytest.raises(ApprovalError, match="aprobadas"):
            gate.execute(proposal["id"])

    def test_cannot_approve_twice(self):
        _, _, _, gate = _stack()
        proposal = _propose(gate)
        gate.approve(proposal["id"], "cristian")
        with pytest.raises(ApprovalError, match="pendientes"):
            gate.approve(proposal["id"], "cristian")

    def test_cannot_revert_unexecuted(self):
        _, _, _, gate = _stack(level=PermissionLevel.ACT_APPROVED)
        proposal = _propose(gate)
        gate.approve(proposal["id"], "cristian")
        with pytest.raises(ApprovalError, match="ejecutadas"):
            gate.revert(proposal["id"], "cristian")

    def test_deny_blocks_execution(self):
        _, _, _, gate = _stack(level=PermissionLevel.ACT_APPROVED)
        proposal = _propose(gate)
        gate.deny(proposal["id"], "cristian", reason="falsa alarma")
        assert gate.get_status(proposal["id"]) == "denied"
        with pytest.raises(ApprovalError):
            gate.execute(proposal["id"])


# ── Registro de inventario en la puerta (sondas Wazuh) ────────────────────────


class TestInventoryRegistration:
    def test_inventory_registration_passes_through_the_gate(self):
        # El registro de inventario pasa por la puerta (ciclo completo):
        # proponer → aprobar → ejecutar → revertir vía la acción inversa.
        _, audit, policy, gate = _stack(level=PermissionLevel.ACT_APPROVED)
        policy.add_scope(ScopeRule(resource_type="probe", resource_id="sonda-01"))
        gate.adapters["register_probe"] = _StubActionAdapter("register_probe")
        gate.adapters["unregister_probe"] = _StubActionAdapter("unregister_probe")
        # Proponer una sonda (registro de inventario, nivel 1): params con
        # lo que la escritura consume (name + ip).
        proposal = gate.propose(
            case_id="case-r",
            action_type="register_probe",
            target_type="probe",
            target_id="sonda-01",
            params={"name": "sonda-01", "ip": "10.0.0.99"},
            agent="prevention",
        )
        assert proposal["status"] == "proposed"
        assert gate.get_status(proposal["id"]) == "proposed"
        # Aprobar (humano identificado) y ejecutar (nivel 2, vía stub).
        decision = gate.approve(proposal["id"], approver="ana")
        assert decision["status"] == "approved"
        result = gate.execute(proposal["id"])
        assert result["status"] == "executed"
        # Revertir mediante la acción inversa del registro de inventario.
        reverted = gate.revert(proposal["id"], approver="ana")
        assert reverted["status"] == "reverted"
        assert reverted["inverse_type"] == "unregister_probe"
        # El log firmado registró todo y la cadena verifica.
        assert audit.verify_chain() is True

    def test_register_probe_with_mismatched_target_is_denied(self):
        _, _, _, gate = _stack()
        # register_probe actúa sobre probes, no sobre hosts: el tipo existe
        # pero el objetivo no cuadra (denegar por defecto).
        with pytest.raises(ApprovalError, match="actúa sobre probe"):
            gate.propose(
                case_id="case-r",
                action_type="register_probe",
                target_type="host",
                target_id="host-01",
            )

    def test_containment_does_not_pass_through_the_inventory_registry(self):
        _, _, _, gate = _stack(level=PermissionLevel.ACT_APPROVED)
        # isolate_host sigue siendo contención: la puerta lo resuelve desde
        # el registro de contención (ocho tipos), no desde el de inventario.
        proposal = _propose(gate)
        assert proposal["status"] == "proposed"
        gate.approve(proposal["id"], "ana")
        result = gate.execute(proposal["id"])
        assert result["status"] == "executed"


# ── Honeypots en la puerta (cuarto registro — despliegue vía AR) ──────────────


class TestHoneypotDeployment:
    def test_deploy_approve_execute_and_revert(self):
        # Proponer → aprobar → ejecutar → revertir vía la acción inversa del
        # registro de honeypots.
        _, audit, _, gate = _stack(level=PermissionLevel.ACT_APPROVED)
        gate.adapters["honeypot_deploy"] = _StubActionAdapter("honeypot_deploy")
        # Proponer el despliegue (nivel 1): params con el nombre (viaja como
        # argumento AR) + metadata del diseño.
        proposal = gate.propose(
            case_id="case-r",
            action_type="honeypot_deploy",
            target_type="host",
            target_id="host-01",
            params={"name": "canary-share-01", "kind": "share canario"},
            agent="prevention",
        )
        assert proposal["status"] == "proposed"
        # Reversibilidad honesta: computada del registro (desplegar ↔ retirar).
        assert proposal["reversible"] is True
        decision = gate.approve(proposal["id"], approver="ana")
        assert decision["status"] == "approved"
        result = gate.execute(proposal["id"])
        assert result["status"] == "executed"
        # Revertir mediante la acción inversa del registro de honeypots.
        reverted = gate.revert(proposal["id"], approver="ana")
        assert reverted["status"] == "reverted"
        assert reverted["inverse_type"] == "honeypot_retire"
        # El log firmado registró todo y la cadena verifica.
        assert audit.verify_chain() is True

    def test_honeypot_deploy_acts_on_hosts(self):
        _, _, _, gate = _stack()
        # honeypot_deploy actúa sobre hosts, no sobre probes: el tipo existe
        # pero el objetivo no cuadra (denegar por defecto).
        with pytest.raises(ApprovalError, match="actúa sobre host"):
            gate.propose(
                case_id="case-r",
                action_type="honeypot_deploy",
                target_type="probe",
                target_id="sonda-01",
            )


# ── Respuestas externas en la puerta (registro Darktrace) ─────────────────────


class TestExternalResponses:
    def _gate_with_device_scope(self):
        _, _, policy, gate = _stack(level=PermissionLevel.ACT_APPROVED)
        policy.add_scope(ScopeRule(resource_type="device", resource_id="007"))
        gate.adapters["darktrace_block_traffic"] = _StubActionAdapter(
            "darktrace_block_traffic"
        )
        gate.adapters["darktrace_tag_device"] = _StubActionAdapter("darktrace_tag_device")
        gate.adapters["darktrace_untag_device"] = _StubActionAdapter(
            "darktrace_untag_device"
        )
        return gate

    def test_unreversible_external_action_is_proposed(self):
        # darktrace_block_traffic: el registro externo lo declara no
        # reversible (Antigena expira por duración; retirarla antes exige el
        # codeid). propose lo acepta — la decisión está documentada en el
        # registro, no se adivina ni se finge.
        gate = self._gate_with_device_scope()
        proposal = gate.propose(
            case_id="case-r",
            action_type="darktrace_block_traffic",
            target_type="device",
            target_id="007",
            params={"action": "connection", "duration": "600", "reason": "exfiltración"},
        )
        assert proposal["status"] == "proposed"
        assert proposal["action_type"] == "darktrace_block_traffic"
        assert proposal["target_type"] == "device"
        assert proposal["target_id"] == "007"
        # Reversibilidad honesta: computada del registro, no un True fijo.
        assert not proposal["reversible"]

    def test_revert_of_unreversible_external_action_is_denied(self):
        # Ciclo completo: proponer → aprobar → ejecutar; revert se deniega
        # (el registro declara la acción no reversible — nunca se finge una
        # reversión; el desbloqueo manual en el panel es la decisión
        # documentada).
        gate = self._gate_with_device_scope()
        proposal = gate.propose(
            case_id="case-r",
            action_type="darktrace_block_traffic",
            target_type="device",
            target_id="007",
            params={"action": "connection", "duration": "600"},
        )
        gate.approve(proposal["id"], "ana")
        result = gate.execute(proposal["id"])
        assert result["status"] == "executed"
        with pytest.raises(ApprovalError, match="no es reversible"):
            gate.revert(proposal["id"], "ana")

    def test_full_cycle_of_reversible_external_action(self):
        gate = self._gate_with_device_scope()
        proposal = gate.propose(
            case_id="case-r",
            action_type="darktrace_tag_device",
            target_type="device",
            target_id="007",
            params={"tag": "Active Threat"},
        )
        assert proposal["status"] == "proposed"
        assert proposal["reversible"]
        gate.approve(proposal["id"], "ana")
        result = gate.execute(proposal["id"])
        assert result["status"] == "executed"
        # Revert mediante la simetría mutua del registro externo.
        reverted = gate.revert(proposal["id"], "ana")
        assert reverted["status"] == "reverted"
        assert reverted["inverse_type"] == "darktrace_untag_device"


# ── Guards de aprobación humana ────────────────────────────────────────────────


class TestApprovalGuards:
    @pytest.mark.parametrize("forbidden", ["responder", "llm", "model", "auto", "turbo", "system"])
    def test_model_and_auto_cannot_approve(self, forbidden):
        _, _, _, gate = _stack()
        proposal = _propose(gate)
        with pytest.raises(PermissionError, match="no puede aprobar"):
            gate.approve(proposal["id"], forbidden)
        assert gate.get_status(proposal["id"]) == "proposed"  # sigue pendiente

    def test_empty_approver_rejected(self):
        _, _, _, gate = _stack()
        proposal = _propose(gate)
        with pytest.raises(PermissionError):
            gate.approve(proposal["id"], "")
        with pytest.raises(PermissionError):
            gate.approve(proposal["id"], "   ")

    def test_human_approver_allowed(self):
        _, _, _, gate = _stack()
        proposal = _propose(gate)
        gate.approve(proposal["id"], "cristian")
        assert gate.get_status(proposal["id"]) == "approved"


# ── Política: nivel, alcance, ritmo ───────────────────────────────────────────


class TestPolicyEnforcement:
    def test_execute_denied_when_level2_disabled(self):
        # Por defecto el nivel es PROPOSE (1): las acciones están desactivadas.
        _, _, _, gate = _stack(level=PermissionLevel.PROPOSE, scope=["host-01"])
        proposal = _propose(gate)
        gate.approve(proposal["id"], "cristian")
        with pytest.raises(PermissionError, match="desactivadas por defecto"):
            gate.execute(proposal["id"])

    def test_execute_denied_without_explicit_scope(self):
        _, _, _, gate = _stack(level=PermissionLevel.ACT_APPROVED, scope=[])
        proposal = _propose(gate)
        gate.approve(proposal["id"], "cristian")
        with pytest.raises(PermissionError, match="alcance explícito"):
            gate.execute(proposal["id"])

    def test_execute_denied_out_of_scope(self):
        _, _, _, gate = _stack(level=PermissionLevel.ACT_APPROVED, scope=["host-01"])
        proposal = _propose(gate, target_id="host-99")  # fuera de alcance
        gate.approve(proposal["id"], "cristian")
        with pytest.raises(PermissionError, match="fuera de alcance"):
            gate.execute(proposal["id"])

    def test_rate_limit_cuts_off(self):
        rate = [RateLimit(max_actions_per_hour=1, action_type="isolate_host")]
        _, _, _, gate = _stack(level=PermissionLevel.ACT_APPROVED, rate=rate)

        first = _propose(gate)
        gate.approve(first["id"], "cristian")
        gate.execute(first["id"])  # consume el único permitido

        second = _propose(gate)
        gate.approve(second["id"], "cristian")
        with pytest.raises(PermissionError, match="límite de ritmo"):
            gate.execute(second["id"])

    def test_unknown_action_denied_by_default(self):
        _, _, _, gate = _stack()
        with pytest.raises(ApprovalError, match="denegar por defecto"):
            gate.propose(
                case_id="case-r",
                action_type="exec_remote_shell",
                target_type="host",
                target_id="host-01",
            )

    def test_target_type_mismatch_rejected(self):
        _, _, _, gate = _stack()
        with pytest.raises(ApprovalError, match="actúa sobre"):
            gate.propose(
                case_id="case-r",
                action_type="isolate_host",
                target_type="account",  # isolate_host actúa sobre host
                target_id="cuenta-x",
            )


# ── Procedencia en el grafo ────────────────────────────────────────────────────


class TestProvenance:
    def test_action_node_linked_to_case_as_evidence(self):
        graph, _, _, gate = _stack()
        proposal = _propose(gate)
        node_id = proposal["id"]

        nodes = graph.query_nodes(node_type=NODE_TYPE_ACTION)
        assert len(nodes) == 1
        assert nodes[0].source_agent == "responder"
        assert graph.verify_chain(node_id) is True

        related = graph.get_related(node_id, "evidencia de")
        assert len(related) == 1
        assert related[0].node_type == "case"


# ── Log firmado ───────────────────────────────────────────────────────────────


class TestSignedAudit:
    def test_signed_chain_verifies(self):
        _, audit, _, _ = _stack(signed=True)
        audit.record("reader", "read", target="x", decision="ok")
        audit.record("cristian", "approve", target="y", decision="approved", approver="cristian")
        assert audit.verify_chain() is True

    def test_unsigned_log_has_no_signature(self):
        _, audit, _, _ = _stack(signed=False)
        entry = audit.record("reader", "read", target="x")
        assert entry.signature is None
        assert audit.verify_chain() is True

    def test_entries_for_returns_lifecycle_in_order(self):
        _, audit, _, gate = _stack(level=PermissionLevel.ACT_APPROVED, signed=True)
        proposal = _propose(gate)
        gate.approve(proposal["id"], "cristian")
        gate.execute(proposal["id"])

        decisions = [e.decision for e in audit.entries_for(proposal["id"])]
        assert decisions == ["proposed", "approved", "executed"]


# ── Agente de respuesta ───────────────────────────────────────────────────────


class _StubLLM(BaseLLM):
    model = "stub-responder"

    def __init__(self, reply: str):
        self.reply = reply

    def chat(self, messages: list[Message]) -> LLMResult:
        return LLMResult(text=self.reply, tokens_used=10)

    def chat_stream(self, messages: list[Message]):
        yield self.reply


VALID_PROPOSAL = """
```json
{
  "action_type": "isolate_host",
  "target_type": "host",
  "target_id": "host-01",
  "params": {"reason": "actividad maliciosa"},
  "reasoning": "el host presenta comportamiento de movimiento lateral"
}
```
"""


class TestResponderAgent:
    def _agent(self, reply: str):
        graph, _, _, gate = _stack(level=PermissionLevel.ACT_APPROVED)
        return ResponderAgent(_StubLLM(reply), graph, gate, case_id="case-r"), gate

    def test_proposes_valid_action(self):
        agent, gate = self._agent(VALID_PROPOSAL)
        proposal = agent.propose_response("task-1", "mimikatz detectado en host-01")
        assert proposal is not None
        assert proposal["action_type"] == "isolate_host"
        assert proposal["status"] == "proposed"
        # Pendiente: el agente NO la ejecuta ni la aprueba.
        assert gate.get_status(proposal["id"]) == "proposed"

    def test_no_action_proposed_returns_none(self):
        agent, _ = self._agent('```json\n{"action_type": null, "reasoning": "nada grave"}\n```')
        assert agent.propose_response("task-1", "telemetría limpia") is None

    def test_unknown_action_from_model_is_dropped(self):
        reply = '```json\n{"action_type": "borrar_ledger", "target_type": "host", "target_id": "host-01"}\n```'
        agent, _ = self._agent(reply)
        assert agent.propose_response("task-1", "hallazgos") is None

    def test_garbage_reply_returns_none(self):
        agent, _ = self._agent("lo siento, no puedo ayudarte con eso")
        assert agent.propose_response("task-1", "hallazgos") is None

    def test_registry_prompt_lleva_el_contrato_de_params(self):
        agent, _ = self._agent("")
        registry = agent._allowed_actions_prompt()
        # block/disable exigen agente en params: el proponente lo ve antes de
        # proponer (la guía y la coerción son el mismo dato del registro).
        assert "block_indicator" in registry
        assert 'params: {"agent"' in registry
        assert "disable_account" in registry
        # isolate_host sigue en el registro (sin contrato de params que inventar).
        assert "- isolate_host" in registry

    def test_prompt_includes_external_responses_with_honest_reversibility(self):
        agent, _ = self._agent("")
        registry = agent._allowed_actions_prompt()
        # El registro externo (NDR/EDR/XDR) es superficie del responder: el
        # modelo ve las tres acciones con su contrato de params.
        assert "darktrace_block_traffic" in registry
        assert "darktrace_tag_device" in registry
        assert "darktrace_untag_device" in registry
        assert 'params: {"tag"' in registry
        # Reversibilidad honesta: la acción sin inversa declarada dice que no
        # la tiene — el modelo no promete lo que el registro no da.
        assert "inversa: ninguna — el desbloqueo es manual en el panel" in registry
        # La simetría mutua de tag/untag se cita.
        assert "inversa: darktrace_untag_device" in registry
        assert "inversa: darktrace_tag_device" in registry

    # Propuesta externa del modelo (darktrace_block_traffic sobre did 007).
    EXTERNAL_PROPOSAL = (
        '\n```json\n{\n  "action_type": "darktrace_block_traffic",\n'
        '  "target_type": "device",\n  "target_id": "007",\n'
        '  "params": {"action": "connection", "duration": "600", '
        '"reason": "exfiltración"},\n'
        '  "reasoning": "el modelo de exfiltración saltó sobre el dispositivo"\n'
        "}\n```\n"
    )

    def test_external_proposal_stays_pending(self):
        agent, gate = self._agent(self.EXTERNAL_PROPOSAL)
        proposal = agent.propose_response(
            "task-1", "model breach de exfiltración sobre did=007"
        )
        assert proposal is not None
        # Pendiente: el agente NO la ejecuta ni la aprueba.
        assert gate.get_status(proposal["id"]) == "proposed"
        assert proposal["action_type"] == "darktrace_block_traffic"
        assert proposal["target_type"] == "device"
        assert proposal["target_id"] == "007"
        # Reversibilidad honesta: computada del registro externo (no
        # reversible).
        assert not proposal["reversible"]

    def test_inventory_is_not_responder_surface(self):
        agent, _ = self._agent(
            '```json\n{"action_type": "register_probe", "target_type": "agent", '
            '"target_id": "sonda-01", "params": {"name": "sonda-01"}}\n```'
        )
        # register_probe tiene su propio comando (register-probe): el
        # responder lo descarta aunque la puerta lo conozca.
        assert agent.propose_response("task-1", "hay que dar de alta una sonda") is None
