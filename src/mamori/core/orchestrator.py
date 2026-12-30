"""Orquestador: recibe el objetivo, abre el caso, vigila límites."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

from mamori.core.audit import AuditLog
from mamori.core.case_graph import CaseGraph
from mamori.core.policy import PolicyEngine, ScopeRule


@dataclass
class CaseState:
    """Estado de un caso en ejecución."""
    case_id: str
    objective: str
    scope: list[str] = field(default_factory=list)
    status: str = "open"
    started_at: float = field(default_factory=time.time)
    elapsed: float = 0
    cost_tokens: int = 0
    tokens_limit: int = 0
    turns_limit: int = 0
    current_turn: int = 0


class Orchestrator:
    """Coordina un caso: abre, vigila límites, cierra."""

    def __init__(
        self,
        case_graph: CaseGraph,
        policy: PolicyEngine | None = None,
        audit: AuditLog | None = None,
    ):
        self.graph = case_graph
        self.policy = policy or PolicyEngine()
        # Log firmado opcional: con él, el cierre de caso deja rastro (el
        # grafo registra el estado; el log solo añade, nunca reescribe).
        self.audit = audit

    def open_case(self, case_id: str, objective: str, scope: list[str] | None = None) -> CaseState:
        """Abre un nuevo caso y lo registra en el grafo y la auditoría."""
        scope = scope or []
        self.graph.create_case(case_id, objective, scope)
        for item in scope:
            # ScopeRule en vez de dict: check_scope accede a .resource_type/.resource_id.
            self.policy.add_scope(
                ScopeRule(resource_type="host", resource_id=item)
            )
        state = CaseState(
            case_id=case_id,
            objective=objective,
            scope=scope,
        )
        return state

    def check_limits(self, state: CaseState, tokens: int = 0, turns: int = 1) -> bool:
        """¿Se han superado los límites del caso?"""
        if state.tokens_limit and state.cost_tokens + tokens > state.tokens_limit:
            return False
        return not (state.turns_limit and state.current_turn + turns > state.turns_limit)

    def record_cost(self, state: CaseState, tokens: int, turns: int = 1) -> None:
        state.cost_tokens += tokens
        state.current_turn += turns
        state.elapsed = time.time() - state.started_at

    def close_case(self, state: CaseState, final_status: str = "closed") -> None:
        with self.graph.session() as sess:
            case_node = self.graph.get_case(state.case_id)
            if case_node:
                data = json.loads(case_node.data)
                data["status"] = final_status
                data["elapsed_seconds"] = state.elapsed
                data["total_tokens"] = state.cost_tokens
                case_node.data = json.dumps(data)
                sess.commit()
        # El cierre deja rastro en el log firmado (si el orquestador tiene
        # uno): el detalle lleva estado, tiempo y tokens del caso.
        if self.audit is not None:
            detail = json.dumps(
                {
                    "status": final_status,
                    "elapsed_seconds": state.elapsed,
                    "total_tokens": state.cost_tokens,
                },
                sort_keys=True,
            )
            self.audit.record(
                "orchestrator",
                "close_case",
                target=state.case_id,
                detail=detail,
                decision=final_status,
            )