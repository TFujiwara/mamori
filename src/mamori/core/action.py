"""Modelo de acciones de respuesta (nivel 2) y registro explícito.

Diseño (documento de diseño, "Niveles de permisos"): toda acción de nivel 2 o
superior tiene una acción inversa definida (aislar/desaislar, bloquear/
desbloquear). El registro es una **lista explícita**: denegar por defecto.
Una acción cuyo tipo no esté aquí no existe para el framework.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ActionSpec:
    """Especificación inmutable de un tipo de acción de respuesta."""

    action_type: str
    inverse_type: str
    target_type: str  # host, account, indicator, network
    description: str = ""
    reversible: bool = True


# Registro explícito de acciones de respuesta. Denegar por defecto: solo lo que
# aparece aquí puede proponerse ni ejecutarse. Cada acción declara su inversa.
ACTION_REGISTRY: dict[str, ActionSpec] = {
    "isolate_host": ActionSpec(
        "isolate_host", "unisolate_host", "host",
        "Aislar un host del EDR / red (corte de conexiones entrantes y salientes)",
    ),
    "unisolate_host": ActionSpec(
        "unisolate_host", "isolate_host", "host",
        "Restaurar la conectividad de un host aislado",
    ),
    "block_indicator": ActionSpec(
        "block_indicator", "unblock_indicator", "indicator",
        "Bloquear un indicador (IP, dominio o hash) en el firewall/perímetro",
    ),
    "unblock_indicator": ActionSpec(
        "unblock_indicator", "block_indicator", "indicator",
        "Retirar un bloqueo de indicador del perímetro",
    ),
    "disable_account": ActionSpec(
        "disable_account", "enable_account", "account",
        "Deshabilitar una cuenta de usuario en el directorio de identidad",
    ),
    "enable_account": ActionSpec(
        "enable_account", "disable_account", "account",
        "Habilitar de nuevo una cuenta deshabilitada",
    ),
}


def get_action_spec(action_type: str) -> ActionSpec | None:
    """Devuelve la especificación de `action_type` o ``None`` si no existe."""
    return ACTION_REGISTRY.get(action_type)


def is_known_action(action_type: str) -> bool:
    return action_type in ACTION_REGISTRY


def is_reversible(action_type: str) -> bool:
    """True si la acción existe y tiene una inversa válida registrada."""
    spec = ACTION_REGISTRY.get(action_type)
    return bool(
        spec
        and spec.reversible
        and spec.inverse_type in ACTION_REGISTRY
        and ACTION_REGISTRY[spec.inverse_type].inverse_type == action_type
    )
