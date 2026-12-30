"""Políticas y niveles de permiso.

El motor decide qué nivel puede alcanzar cada agente en cada caso.
Deniega por defecto.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from enum import IntEnum


class PermissionLevel(IntEnum):
    OBSERVE = 0       # Consultar SIEM, EDR, logs — sin efectos
    PROPOSE = 1       # Redactar reglas, informes, borradores
    ACT_APPROVED = 2  # Aislar, bloquear, revertir — requiere aprobación humana
    AUTOMATE = 3      # Respuestas preaprobadas de bajo riesgo (desactivado por defecto)


@dataclass
class ScopeRule:
    """Un host, cuenta o red dentro del alcance del caso."""
    resource_type: str  # host, account, network
    resource_id: str
    description: str = ""


@dataclass
class RateLimit:
    """Máximo de acciones por hora y tipo."""
    max_actions_per_hour: int
    action_type: str


class PolicyEngine:
    """Motor de políticas: niveles, alcance, límites de ritmo."""

    def __init__(self, automate_disabled: bool = True):
        self.level: PermissionLevel = PermissionLevel.PROPOSE
        self.scope: list[ScopeRule] = []
        self.rate_limits: list[RateLimit] = []
        self.automate_disabled = automate_disabled
        # Marca de tiempo de acciones ejecutadas por tipo: ventana deslizante
        # de una hora ("un máximo de acciones por hora y por tipo").
        self._action_timestamps: dict[str, list[float]] = {}

    def check_level(self, required_level: PermissionLevel) -> bool:
        """¿El nivel actual del caso permite la acción requerida?"""
        if required_level == PermissionLevel.AUTOMATE and self.automate_disabled:
            return False
        return self.level >= required_level

    def check_scope(self, resource_type: str, resource_id: str) -> bool:
        """¿El recurso está dentro del alcance del caso?"""
        if not self.scope:
            return True  # sin restricción explícita
        return any(
            r.resource_type == resource_type and r.resource_id == resource_id
            for r in self.scope
        )

    def check_rate(self, action_type: str) -> bool:
        """¿Se ha superado el límite de ritmo de este tipo en la última hora?"""
        limit = next((r for r in self.rate_limits if r.action_type == action_type), None)
        if limit is None:
            return True  # sin límite configurado → permitido
        now = time.time()
        recent = [t for t in self._action_timestamps.get(action_type, []) if now - t < 3600]
        return not len(recent) >= limit.max_actions_per_hour

    def record_action(self, action_type: str) -> None:
        self._action_timestamps.setdefault(action_type, []).append(time.time())

    def add_scope(self, rule: ScopeRule) -> None:
        self.scope.append(rule)