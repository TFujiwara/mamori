"""Puerta de aprobación: el único camino hacia una acción de nivel 2.

Flujo (documento de diseño, "Agente de respuesta → Política y aprobación →
Adaptadores de acción"):

1. ``propose``  — el agente de respuesta redacta una acción (nivel 1: proponer).
   Queda registrada como nodo del grafo (procedencia) y como entrada "proposed"
   en el log firmado.
2. ``approve`` / ``deny`` — decisión **humana**, caso por caso, con evidencia
   adjunta. El modelo y los modos automáticos no pueden aprobar (guarda de
   identidades prohibidas).
3. ``execute`` — solo si está aprobada y pasa el motor de políticas (nivel 2,
   alcance explícito, límite de ritmo). Ejecuta vía adaptador de acción.
4. ``revert`` — deshace una acción ejecutada mediante su acción inversa.

El estado de cada acción se deriva del log de auditoría firmado (fuente
autoritaria, append-only): la última entrada para una proposals marca su estado.
El grafo guarda la propuesta inmutable con su procedencia; el log guarda las
decisiones. Separación provenance/decisión a propósito.
"""

from __future__ import annotations

import json
import time
from typing import Any

from mamori.core.action import (
    get_external_spec,
    get_gate_spec,
    is_action_reversible,
    is_external_reversible,
    is_honeypot_reversible,
    is_registration_reversible,
    is_reversible,
)
from mamori.core.audit import AuditLog
from mamori.core.case_graph import NODE_TYPE_ACTION, CaseGraph
from mamori.core.policy import PermissionLevel, PolicyEngine


class ApprovalError(Exception):
    """Transición de estado inválida o acción mal configurada."""


class ApprovalGate:
    """Gestiona el ciclo de vida de las acciones de respuesta (nivel 2)."""

    # Identidades que nunca pueden aprobar ni denegar: el modelo ni ningún modo
    # automático, ni los nombres de producto (actuales ni los históricos).
    # Diseño: "prohibir que el modelo o un modo automático aprueben acciones de
    # nivel 2". Un humano aprueba siempre con su identidad propia.
    FORBIDDEN_APPROVERS = frozenset({
        "watch", "hunt", "harden", "contain",
        "responder", "reader", "engineer", "llm", "model", "auto", "automated",
        "turbo", "system", "mamori", "orchestrator", "planner", "gate",
        "approval", "approval_gate",
    })

    def __init__(
        self,
        graph: CaseGraph,
        audit: AuditLog,
        policy: PolicyEngine,
        adapters: dict[str, Any] | None = None,
    ):
        self.graph = graph
        self.audit = audit
        self.policy = policy
        self.adapters: dict[str, Any] = adapters or {}

    # ── Estado derivado del log firmado ──────────────────────────────────────

    def get_status(self, proposal_id: str) -> str:
        """Estado actual de la acción: decisión de la última entrada del log."""
        entries = self.audit.entries_for(proposal_id)
        if not entries:
            return "unknown"
        return entries[-1].decision or "unknown"

    def _proposal_data(self, proposal_id: str) -> dict[str, Any]:
        with self.graph.session() as sess:
            from mamori.core.case_graph import CaseNode
            node = sess.query(CaseNode).filter_by(id=proposal_id).first()
        if node is None:
            raise ApprovalError(f"propuesta inexistente: {proposal_id}")
        return json.loads(node.data)

    def _require_human(self, approver: str | None) -> str:
        if not approver or not approver.strip():
            raise PermissionError("toda acción de nivel 2 requiere un aprobador humano identificado")
        if approver.strip().lower() in self.FORBIDDEN_APPROVERS:
            raise PermissionError(
                f"la identidad {approver!r} no puede aprobar acciones de nivel 2 "
                "(el modelo y los modos automáticos quedan excluidos)"
            )
        return approver.strip()

    # ── 1. Proponer (nivel 1) ─────────────────────────────────────────────────

    def propose(
        self,
        case_id: str,
        action_type: str,
        target_type: str,
        target_id: str,
        *,
        params: dict[str, Any] | None = None,
        evidence_node_ids: list[str] | None = None,
        agent: str = "responder",
        model: str | None = None,
        query: str | None = None,
    ) -> dict[str, Any]:
        """Redacta una acción de respuesta y la deja pendiente de aprobación.

        Denegar por defecto: el tipo debe estar en el registro explícito, ser
        reversible y coincidir con su tipo de objetivo. Proponer es actividad de
        nivel 1 (PROPOSE).
        """
        # Spec unificada: contención, registro de inventario Wazuh, registro
        # externo o registro de honeypots (las tablas siguen siendo
        # independientes; la puerta lee sin mezclar). Fuera de las cuatro
        # tablas: denegar por defecto.
        gate_spec = get_gate_spec(action_type)
        if gate_spec is None:
            raise ApprovalError(
                f"tipo de acción no registrado (denegar por defecto): {action_type!r}"
            )
        # Validación de tipo: registro de contención, de inventario Wazuh, de
        # respuesta externa (Darktrace...) o de honeypots. Fuera de las cuatro
        # tablas: denegar por defecto. La simetría mutua se exige a toda acción
        # reversible; la única excepción es la declaración explícita del
        # registro externo (darktrace_block_traffic: reversible False — las
        # acciones manuales de Antigena expiran por duración y retirarla antes
        # exige el codeid, que solo existe tras ejecutar: se propone, pero
        # revert la deniega tipado y el desbloqueo es manual en el panel).
        declared_irreversible = False
        external_spec = get_external_spec(action_type)
        if external_spec is not None:
            declared_irreversible = not external_spec.reversible
        if (
            not is_reversible(action_type)
            and not is_registration_reversible(action_type)
            and not is_external_reversible(action_type)
            and not is_honeypot_reversible(action_type)
            and not declared_irreversible
        ):
            raise ApprovalError(f"la acción {action_type!r} no tiene inversa definida")
        if target_type != gate_spec.target_type:
            raise ApprovalError(
                f"{action_type} actúa sobre {gate_spec.target_type}, "
                f"no sobre {target_type!r}"
            )
        if not self.policy.check_level(PermissionLevel.PROPOSE):
            raise PermissionError("nivel insuficiente para proponer acciones")

        data = {
            "case_id": case_id,
            "action_type": action_type,
            "target_type": target_type,
            "target_id": target_id,
            "level": int(PermissionLevel.ACT_APPROVED),
            # Reversibilidad honesta: computada del registro, no un True fijo.
            "reversible": is_action_reversible(action_type),
            "inverse_type": gate_spec.inverse_type,
            "params": params or {},
            "evidence_node_ids": evidence_node_ids or [],
            "status": "proposed",
            "proposed_at": time.time(),
        }
        node = self.graph.add_node(
            node_type=NODE_TYPE_ACTION,
            data=data,
            agent=agent,
            tool="approval_gate",
            query=query,
            model=model,
        )
        if case_id:
            self.graph.add_edge(node.id, case_id, "evidencia de", agent=agent, tool="approval_gate")

        self.audit.record(
            actor=agent,
            action="propose_action",
            target=node.id,
            detail=json.dumps(data, sort_keys=True),
            decision="proposed",
            approver=None,
        )
        return {**data, "id": node.id, "status": "proposed"}

    # ── 2. Decisión humana ──────────────────────────────────────────────────────

    def approve(self, proposal_id: str, approver: str) -> dict[str, Any]:
        """Aprueba una propuesta pendiente. Solo un humano identificado."""
        approver = self._require_human(approver)
        if self.get_status(proposal_id) != "proposed":
            raise ApprovalError(
                f"solo se aprueban propuestas pendientes (estado actual: {self.get_status(proposal_id)})"
            )
        self.audit.record(
            actor=approver,
            action="approve_action",
            target=proposal_id,
            detail=self._proposal_data(proposal_id).get("action_type", ""),
            decision="approved",
            approver=approver,
        )
        return {"id": proposal_id, "status": "approved", "approver": approver}

    def deny(self, proposal_id: str, approver: str, reason: str = "") -> dict[str, Any]:
        """Deniega una propuesta pendiente. Solo un humano identificado."""
        approver = self._require_human(approver)
        if self.get_status(proposal_id) != "proposed":
            raise ApprovalError(
                f"solo se deniegan propuestas pendientes (estado actual: {self.get_status(proposal_id)})"
            )
        self.audit.record(
            actor=approver,
            action="deny_action",
            target=proposal_id,
            detail=reason or self._proposal_data(proposal_id).get("action_type", ""),
            decision="denied",
            approver=approver,
        )
        return {"id": proposal_id, "status": "denied", "approver": approver}

    # ── 3. Ejecutar (nivel 2, tras aprobación) ───────────────────────────────────

    def execute(self, proposal_id: str) -> dict[str, Any]:
        """Ejecuta una acción aprobada si pasa el motor de políticas."""
        if self.get_status(proposal_id) != "approved":
            raise ApprovalError(
                f"solo se ejecutan acciones aprobadas (estado actual: {self.get_status(proposal_id)})"
            )
        if not self.policy.check_level(PermissionLevel.ACT_APPROVED):
            raise PermissionError(
                "nivel 2 (ACT_APPROVED) desactivado: las acciones de respuesta "
                "están desactivadas por defecto"
            )

        data = self._proposal_data(proposal_id)
        action_type = data["action_type"]
        target_id = data["target_id"]

        # Alcance explícito: denegar por defecto para operaciones peligrosas.
        if not self.policy.scope:
            raise PermissionError(
                "el caso no tiene alcance explícito: las acciones de nivel 2 "
                "requieren una lista explícita de recursos (denegar por defecto)"
            )
        if not self.policy.check_scope(data["target_type"], target_id):
            raise PermissionError(f"fuera de alcance: {data['target_type']}/{target_id}")

        # Límite de ritmo: corte automático si se supera.
        if not self.policy.check_rate(action_type):
            raise PermissionError(f"límite de ritmo superado para {action_type!r}")

        adapter = self.adapters.get(action_type)
        if adapter is None:
            raise ApprovalError(f"no hay adaptador de acción registrado para {action_type!r}")

        result = adapter.execute(target_id, data.get("params"))
        self.policy.record_action(action_type)
        self.audit.record(
            actor="approval_gate",
            action="execute_action",
            target=proposal_id,
            detail=json.dumps({"action_type": action_type, "target": target_id, "result": result},
                               sort_keys=True, default=str),
            decision="executed",
            approver=None,
        )
        return {"id": proposal_id, "status": "executed", "result": result}

    # ── 4. Revertir (acción inversa) ────────────────────────────────────────────

    def revert(self, proposal_id: str, approver: str) -> dict[str, Any]:
        """Deshace una acción ejecutada mediante su acción inversa.

        Revertir también cambia sistemas, así que exige aprobación humana y
        nivel 2, igual que ejecutar.
        """
        approver = self._require_human(approver)
        if self.get_status(proposal_id) != "executed":
            raise ApprovalError(
                f"solo se revierten acciones ejecutadas (estado actual: {self.get_status(proposal_id)})"
            )
        if not self.policy.check_level(PermissionLevel.ACT_APPROVED):
            raise PermissionError("nivel 2 desactivado: no se pueden revertir acciones")

        data = self._proposal_data(proposal_id)
        action_type = data["action_type"]
        # Spec unificada: contención, registro de inventario Wazuh, registro
        # externo o registro de honeypots (misma disciplina de simetría mutua
        # en las cuatro tablas).
        gate_spec = get_gate_spec(action_type)
        if gate_spec is None or not (
            is_reversible(action_type)
            or is_registration_reversible(action_type)
            or is_external_reversible(action_type)
            or is_honeypot_reversible(action_type)
        ):
            raise ApprovalError(f"la acción {action_type!r} no es reversible")

        adapter = self.adapters.get(action_type)
        if adapter is None:
            raise ApprovalError(f"no hay adaptador para revertir {action_type!r}")

        result = adapter.reverse(data["target_id"], data.get("params"))
        self.audit.record(
            actor=approver,
            action="revert_action",
            target=proposal_id,
            detail=json.dumps(
                {"action_type": action_type, "inverse_type": gate_spec.inverse_type,
                 "target": data["target_id"], "result": result},
                sort_keys=True, default=str,
            ),
            decision="reverted",
            approver=approver,
        )
        return {"id": proposal_id, "status": "reverted", "inverse_type": gate_spec.inverse_type,
                "result": result}
