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
    #: Contrato de params que exige el transporte para esta acción (vacío =
    #: sin params adicionales). Lo alimenta el registro al prompt del
    #: proponente (_allowed_actions_prompt): el modelo sabe qué debe llevar
    #: params antes de proponer, y el adaptador lo exige al ejecutar — la
    #: guía y la coerción son el mismo dato.
    params_hint: str = ""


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
        # El bloqueo se ejecuta vía active-response sobre un agente Wazuh:
        # sin agente en params no hay despachador posible.
        params_hint='params: {"agent": "<id del agente Wazuh que ejecuta el '
        'bloqueo, citado en la evidencia>"}',
    ),
    "unblock_indicator": ActionSpec(
        "unblock_indicator", "block_indicator", "indicator",
        "Retirar un bloqueo de indicador del perímetro",
        params_hint='params: {"agent": "<id del agente Wazuh que ejecuta el '
        'desbloqueo, citado en la evidencia>"}',
    ),
    "disable_account": ActionSpec(
        "disable_account", "enable_account", "account",
        "Deshabilitar una cuenta de usuario en el directorio de identidad",
        # El disable-account de active-response corre sobre un agente: sin
        # agente en params no hay despachador posible.
        params_hint='params: {"agent": "<id del agente Wazuh que deshabilita '
        'la cuenta, citado en la evidencia>"}',
    ),
    "enable_account": ActionSpec(
        "enable_account", "disable_account", "account",
        "Habilitar de nuevo una cuenta deshabilitada",
        params_hint='params: {"agent": "<id del agente Wazuh que habilita la '
        'cuenta, citado en la evidencia>"}',
    ),
    # Escanear con YARA en endpoints es nivel 2: toca el endpoint, así que
    # exige aprobación, alcance limitado (un host o un grupo del caso) y
    # tope de CPU y de tiempo explícitos (scan_params_ok).
    "yara_scan": ActionSpec(
        "yara_scan", "yara_scan_cancel", "host",
        "Escanear un host con YARA (tope de CPU y de tiempo explícito; "
        "alcance limitado a un host o grupo del caso)",
    ),
    "yara_scan_cancel": ActionSpec(
        "yara_scan_cancel", "yara_scan", "host",
        "Cancelar un escaneo YARA en curso en un host",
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


# ---------------------------------------------------------------------------
# Registro de inventario: alta/baja de sondas (escrituras Wazuh de nivel 2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RegistrationSpec:
    """Spec de una escritura de inventario Wazuh. Registro SEPARADO del de
    contención (que sigue cerrado en ocho tipos): toda escritura fuera de
    ambas tablas se deniega. Misma disciplina: simetría mutua (la inversa
    debe existir y apuntar de vuelta)."""

    action_type: str
    inverse_type: str
    target_type: str  # probe (único tipo de objetivo de este registro)
    description: str = ""


def get_registration_spec(action_type: str) -> RegistrationSpec | None:
    """Devuelve la spec de `action_type`, o None si no existe (denegar por
    defecto: el registro explícito es la única fuente de verdad)."""
    if action_type == "register_probe":
        return RegistrationSpec(
            action_type="register_probe",
            inverse_type="unregister_probe",
            target_type="probe",
            description=(
                "Registrar una sonda/decoy en el inventario del manager Wazuh "
                "(POST /agents; la clave devuelta por el manager nunca se registra)"
            ),
        )
    if action_type == "unregister_probe":
        return RegistrationSpec(
            action_type="unregister_probe",
            inverse_type="register_probe",
            target_type="probe",
            description=(
                "Retirar una sonda del inventario del manager Wazuh "
                "(DELETE /agents, resuelto por nombre)"
            ),
        )
    return None


def is_known_registration(action_type: str) -> bool:
    """¿Existe `action_type` en el registro de inventario?"""
    return get_registration_spec(action_type) is not None


def is_registration_reversible(action_type: str) -> bool:
    """Simetría mutua en el registro de inventario (misma disciplina que la
    contención: la inversa existe y apunta de vuelta)."""
    spec = get_registration_spec(action_type)
    if spec is None:
        return False
    inverse = get_registration_spec(spec.inverse_type)
    if inverse is None:
        return False
    return inverse.inverse_type == action_type


def all_registration_specs() -> list[RegistrationSpec]:
    """El registro de inventario completo, en orden de declaración."""
    specs: list[RegistrationSpec] = []
    for action_type in ("register_probe", "unregister_probe"):
        spec = get_registration_spec(action_type)
        if spec is not None:
            specs.append(spec)
    return specs


# ---------------------------------------------------------------------------
# Lectura unificada para la puerta (propose/revert)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GateSpec:
    """Lectura unificada de la puerta: la spec de un `action_type` desde
    cualquiera de los registros explícitos (contención, inventario). Las
    tablas siguen siendo independientes; esto solo unifica la lectura para
    la puerta sin mezclarlas."""

    action_type: str
    inverse_type: str
    target_type: str
    description: str


def get_gate_spec(action_type: str) -> GateSpec | None:
    """Busca `action_type` en el registro de contención y, si no está, en el
    de inventario. Fuera de ambas tablas: None (denegar por defecto)."""
    spec = get_action_spec(action_type)
    if spec is not None:
        return GateSpec(
            action_type=spec.action_type,
            inverse_type=spec.inverse_type,
            target_type=spec.target_type,
            description=spec.description,
        )
    registration = get_registration_spec(action_type)
    if registration is not None:
        return GateSpec(
            action_type=registration.action_type,
            inverse_type=registration.inverse_type,
            target_type=registration.target_type,
            description=registration.description,
        )
    return None
