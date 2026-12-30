"""Adaptador de acción de referencia: registra la acción sin efectos reales.

Sirve de plantilla y de doble de prueba para el ciclo completo (proponer →
aprobar → ejecutar → revertir) sin depender de un EDR, firewall o directorio
reales. Un adaptador de producción implementa ``ActionAdapter`` contra la
herramienta real y se inyecta en la ``ApprovalGate`` en su lugar.
"""

from __future__ import annotations

from typing import Any

from mamori.adapters.action.base import ActionAdapter
from mamori.core.action import ACTION_REGISTRY


class DryRunActionAdapter(ActionAdapter):
    """Adaptador de acción que simula la ejecución y la revierte.

    No toca sistemas reales: acumula las llamadas en ``self.calls`` para poder
    asertar sobre ellas en pruebas. Todas las acciones dry-run son reversibles.
    """

    def __init__(self, action_type: str):
        if action_type not in ACTION_REGISTRY:
            raise ValueError(f"tipo de acción no registrado: {action_type}")
        self.action_type = action_type
        self.calls: list[dict[str, Any]] = []

    @property
    def reversible(self) -> bool:
        return True

    def execute(self, target: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        call = {"op": "execute", "action": self.action_type, "target": target, "params": params or {}}
        self.calls.append(call)
        return {"status": "simulated", "action": self.action_type, "target": target}

    def reverse(self, target: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        call = {"op": "reverse", "action": self.action_type, "target": target, "params": params or {}}
        self.calls.append(call)
        return {"status": "simulated", "action": self.action_type, "target": target, "reverted": True}


def build_dry_run_registry() -> dict[str, DryRunActionAdapter]:
    """Construye un adaptador dry-run por cada tipo de acción registrado.

    Devuelve el mapa ``action_type -> ActionAdapter`` que consume la
    ``ApprovalGate``. Útil para pruebas y para levantar el framework sin
    Herramientas reales conectadas.
    """
    return {action_type: DryRunActionAdapter(action_type) for action_type in ACTION_REGISTRY}
