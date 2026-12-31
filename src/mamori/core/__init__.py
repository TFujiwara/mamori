"""Núcleo de Mamori: orquestación, grafo del caso, política y auditoría.

Piezas del documento de diseño: ``Orchestrator`` (abre y vigila el caso),
``Planner`` (descompone en tareas), ``CaseGraph`` (memoria compartida con
procedencia), ``PolicyEngine`` (niveles, alcance, ritmo), ``AuditLog`` (log
encadenado y firmado), ``ApprovalGate`` (único camino a las acciones de nivel 2)
y el registro explícito de acciones reversibles.
"""

from mamori.core.action import (
    ACTION_REGISTRY,
    ActionSpec,
    GateSpec,
    RegistrationSpec,
    all_registration_specs,
    get_action_spec,
    get_gate_spec,
    get_registration_spec,
    is_known_registration,
    is_registration_reversible,
    is_reversible,
)
from mamori.core.approval import ApprovalError, ApprovalGate
from mamori.core.audit import SCHEMA_V2, AuditEntry, AuditLog, audit_actor_equivalent
from mamori.core.case_graph import CaseGraph
from mamori.core.orchestrator import CaseState, Orchestrator
from mamori.core.planner import Planner, Task
from mamori.core.policy import PermissionLevel, PolicyEngine, RateLimit, ScopeRule

__all__ = [
    "ACTION_REGISTRY",
    "SCHEMA_V2",
    "ActionSpec",
    "ApprovalError",
    "ApprovalGate",
    "AuditEntry",
    "AuditLog",
    "CaseGraph",
    "CaseState",
    "GateSpec",
    "Orchestrator",
    "PermissionLevel",
    "Planner",
    "PolicyEngine",
    "RateLimit",
    "RegistrationSpec",
    "ScopeRule",
    "Task",
    "all_registration_specs",
    "audit_actor_equivalent",
    "get_action_spec",
    "get_gate_spec",
    "get_registration_spec",
    "is_known_registration",
    "is_registration_reversible",
    "is_reversible",
]
