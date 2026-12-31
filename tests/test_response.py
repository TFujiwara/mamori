"""Tests de la respuesta con aprobación (v0.4, nivel 2).

Cubre el ciclo completo proponer → aprobar → ejecutar → revertir, los guards
de política (nivel, alcance, ritmo), la exclusión del modelo como aprobador y
la firma del log de auditoría.
"""

from __future__ import annotations

import pytest

from mamori.adapters.action import build_dry_run_registry
from mamori.agents.responder import ResponderAgent
from mamori.core.action import ACTION_REGISTRY, is_reversible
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
