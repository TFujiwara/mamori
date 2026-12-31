"""Contención vía active-response de Wazuh y capa de producción unificada
(``WazuhManagerAdapter``): el único camino desde la puerta de aprobación hacia
las escrituras reales del manager.

Despacho por registro (espejo de ``guarded_write`` de Blood):

- sondas (register/unregister_probe) → escrituras de inventario
  (POST/DELETE /agents, en ``inventory``);
- contención → PUT /active-response;
- yara y tipos fuera de registro → denegación tipada (yara no tiene endpoint
  AR en Wazuh: requiere un backend YARA aparte).

La clave que el manager devuelve en el alta de sondas NUNCA sale del paquete
(``inventory`` la descarta). El AR no devuelve claves (a diferencia del alta
de sondas), así que no hay secreto que descartar en la contención.

Resultado honesto: ``ContainmentResult`` — solo lo que reportó el manager; no
se afirma que el agente ejecutó el comando (eso lo registra el agente en
active-responses.log): outcome "dispatched" = el manager lo aceptó y lo
releyó al agente.

Los fallos se propagan como los errores tipados del adaptador Wazuh
(``WazuhWriteDeniedError``, ``WazuhHttpError``, ``WazuhBadResponseError``,
``WazuhRequestError``/``WazuhResponseError``): quien ejecuta ve el fallo
tipado, nunca un resultado fingido.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any

from mamori.adapters.action.base import ActionAdapter
from mamori.adapters.wazuh import client
from mamori.adapters.wazuh.client import (
    WazuhBadResponseError,
    WazuhConfig,
    WazuhWriteDeniedError,
    authenticate,
)
from mamori.adapters.wazuh.inventory import inventory_write
from mamori.core.action import (
    get_action_spec,
    get_gate_spec,
    get_registration_spec,
    is_registration_reversible,
    is_reversible,
)


@dataclass(frozen=True)
class ActiveResponseConfig:
    """Configuración de comandos de active-response: qué comando AR ejecuta
    cada acción de contención.

    Los despliegues varían (scripts stock vs custom con ``!prefijo``): todo
    configurable por env. Las inversas quedan sin default — el API de Wazuh
    solo acepta la acción "add" de los scripts stock (no revierte
    firewall-drop), así que retirar un bloqueo/aislamiento exige un script AR
    inverso explícito; sin él, la inversa se deniega tipada.
    """

    #: isolate_host → comando AR (default "host-isolation"; suele requerir
    #: script custom de cuarentena en el agente).
    isolate: str
    #: unisolate_host → comando AR inverso (default vacío → denegación tipada).
    unisolate: str
    #: block_indicator → comando AR (default "firewall-drop", script stock).
    block: str
    #: unblock_indicator → comando AR inverso (default vacío → denegación tipada).
    unblock: str
    #: disable_account → comando AR (default "disable-account", script stock).
    disable_account: str
    #: enable_account → comando AR inverso (default vacío → denegación tipada).
    enable_account: str


def active_response_config_from_env() -> ActiveResponseConfig:
    """Configuración de AR leída del entorno (``MAMORI_AR_*``). Defaults stock
    documentados; las inversas sin default (el API no revierte scripts
    stock)."""

    def _var(name: str, default: str) -> str:
        return os.environ.get(name, "") or default

    return ActiveResponseConfig(
        isolate=_var("MAMORI_AR_ISOLATE", "host-isolation"),
        unisolate=_var("MAMORI_AR_UNISOLATE", ""),
        block=_var("MAMORI_AR_BLOCK", "firewall-drop"),
        unblock=_var("MAMORI_AR_UNBLOCK", ""),
        disable_account=_var("MAMORI_AR_DISABLE", "disable-account"),
        enable_account=_var("MAMORI_AR_ENABLE", ""),
    )


@dataclass(frozen=True)
class ContainmentResult:
    """Resultado de un despacho de contención: solo lo que el manager
    reportó. No se afirma que el agente ejecutó el comando (eso lo registra el
    agente en active-responses.log): outcome "dispatched" = el manager lo
    aceptó y lo releyó al agente. El AR no devuelve claves (a diferencia del
    alta de sondas), así que no hay secreto que descartar aquí."""

    command: str
    agent: str
    outcome: str
    message: str


@dataclass(frozen=True)
class _ContainmentPlan:
    """Plan de despacho de una acción de contención: comando AR, agente
    objetivo y argumentos (mapeo interno, no viaja por la red)."""

    command: str
    agent: str
    arguments: list[str]


def _require_agent(params: dict[str, Any] | None) -> str:
    """Extrae el agente objetivo de los params. El active-response corre
    sobre agentes: block/disable necesitan saber sobre cuál. Sin agent →
    ``WazuhWriteDeniedError`` (denegar por defecto: no se adivina el agente).

    params llega ya parseado (dict) desde la puerta; los params crudos los
    valida la puerta al proponer."""
    if not params:
        raise WazuhWriteDeniedError(
            "falta el agente objetivo en params (el active-response corre "
            "sobre agentes)"
        )
    agent = params.get("agent")
    if not isinstance(agent, str) or not agent:
        raise WazuhWriteDeniedError(
            'falta el agente objetivo en params (campo "agent")'
        )
    return agent


def _ar_message(text: str) -> str:
    """Extrae el message que el manager reportó (honesto: se reporta lo que
    dijo el manager, no se inventa la ejecución en el agente)."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise WazuhBadResponseError(
            "la respuesta de active-response no es JSON válido"
        ) from exc
    if not isinstance(doc, dict):
        return ""
    message = doc.get("message")
    return message if isinstance(message, str) else ""


def _containment_write(
    cfg: WazuhConfig,
    ar: ActiveResponseConfig,
    action_type: str,
    target_id: str,
    params: dict[str, Any] | None,
) -> dict[str, Any]:
    """Despacho de contención vía active-response (PUT /active-response):
    mapea la acción a su comando AR configurable y despacha sobre el agente
    objetivo.

    Denegar por defecto: yara (sin endpoint AR), comando inverso sin
    configurar, agente ausente en params o host vacío → error tipado.
    """
    if not cfg.host:
        raise WazuhWriteDeniedError(
            "manager Wazuh no configurado (MAMORI_WAZUH_HOST)"
        )
    if action_type == "isolate_host":
        plan = _ContainmentPlan(command=ar.isolate, agent=target_id, arguments=[])
    elif action_type == "unisolate_host":
        plan = _ContainmentPlan(command=ar.unisolate, agent=target_id, arguments=[])
    elif action_type == "block_indicator":
        plan = _ContainmentPlan(
            command=ar.block, agent=_require_agent(params), arguments=[target_id]
        )
    elif action_type == "unblock_indicator":
        plan = _ContainmentPlan(
            command=ar.unblock, agent=_require_agent(params), arguments=[target_id]
        )
    elif action_type == "disable_account":
        plan = _ContainmentPlan(
            command=ar.disable_account,
            agent=_require_agent(params),
            arguments=[target_id],
        )
    elif action_type == "enable_account":
        plan = _ContainmentPlan(
            command=ar.enable_account,
            agent=_require_agent(params),
            arguments=[target_id],
        )
    else:
        raise WazuhWriteDeniedError(
            f"la acción '{action_type}' no tiene endpoint de active-response "
            "en Wazuh (yara requiere un backend YARA aparte)"
        )
    if not plan.command:
        raise WazuhWriteDeniedError(
            f"el comando AR de '{action_type}' no está configurado "
            "(MAMORI_AR_*): el API de Wazuh no revierte los scripts stock"
        )
    token = authenticate(cfg)
    # Cuerpo wire (formato del cliente de referencia): command +
    # agents_list (array de ids) + arguments (array) + custom.
    payload = {
        "command": plan.command,
        "agents_list": [plan.agent],
        "arguments": plan.arguments,
        "custom": True,
    }
    status, body = client._send(
        "PUT",
        f"https://{cfg.host}:{cfg.port}/active-response",
        headers={"Authorization": f"Bearer {token}"},
        json_body=payload,
        verify_ssl=cfg.verify_ssl,
    )
    client._check_status(status)
    text = client._decode_body(body)
    result = ContainmentResult(
        command=plan.command,
        agent=plan.agent,
        outcome="dispatched",
        message=_ar_message(text),
    )
    return {
        "command": result.command,
        "agent": result.agent,
        "outcome": result.outcome,
        "message": result.message,
    }


def _guarded_write(
    cfg: WazuhConfig,
    ar: ActiveResponseConfig,
    action_type: str,
    target_id: str,
    params: dict[str, Any] | None,
) -> dict[str, Any]:
    """Despacho unificado de escrituras: enruta por registro. Inventario
    (sondas) → escrituras de inventario; contención → active-response (yara →
    denegación: sin endpoint AR en Wazuh); fuera de ambas tablas → denegación
    por defecto.

    Ramas defensivas: el adaptador solo se construye para tipos
    despachables, así que por la capa no se llega aquí con yara o desconocido;
    la comprobación existe para quien llame el despachador directamente
    (denegar por defecto sin adivinar — espejo del NoAdapter de Blood)."""
    if get_registration_spec(action_type) is not None:
        return inventory_write(cfg, action_type, params)
    if get_action_spec(action_type) is not None:
        if action_type in ("yara_scan", "yara_scan_cancel"):
            raise WazuhWriteDeniedError(
                f"la acción '{action_type}' no tiene endpoint de active-response "
                "en Wazuh (yara requiere un backend YARA aparte)"
            )
        return _containment_write(cfg, ar, action_type, target_id, params)
    raise WazuhWriteDeniedError(f"tipo de acción no registrado: {action_type}")


class WazuhManagerAdapter(ActionAdapter):
    """Capa de producción unificada del manager Wazuh: el único camino desde
    la puerta de aprobación hacia las escrituras reales.

    Despacha por registro: sondas (register/unregister_probe) →
    POST/DELETE /agents; contención → PUT /active-response; yara y tipos fuera
    de registro → denegación. La clave que devuelve el manager en el alta de
    sondas NUNCA sale de este paquete.

    Denegar por defecto: un tipo no despachable rehúsa la construcción
    (``ValueError`` — espejo del NoAdapter de Blood: el adaptador solo existe
    para tipos que puede despachar; yara exige un mensaje propio: requiere un
    backend YARA aparte).

    Adaptación Python: la capa de Blood despacha por llamada (el action_type
    llega a execute/reverse); el ABC de Python fija el tipo por adaptador
    (la puerta lo indexa en su mapa), así que aquí el tipo se fija en la
    construcción y ``build_wazuh_manager_registry`` monta uno por tipo
    despachable.
    """

    def __init__(self, cfg: WazuhConfig, ar: ActiveResponseConfig, action_type: str):
        gate_spec = get_gate_spec(action_type)
        if gate_spec is None:
            raise ValueError(f"tipo de acción no registrado: {action_type}")
        if action_type in ("yara_scan", "yara_scan_cancel"):
            raise ValueError(
                f"{action_type} no tiene endpoint de active-response en Wazuh "
                "(requiere un backend YARA aparte)"
            )
        self.cfg = cfg
        self.ar = ar
        self.action_type = action_type
        self._inverse_type = gate_spec.inverse_type

    @property
    def reversible(self) -> bool:
        return is_reversible(self.action_type) or is_registration_reversible(
            self.action_type
        )

    def execute(self, target: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return _guarded_write(self.cfg, self.ar, self.action_type, target, params)

    def reverse(self, target: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        # La inversa sale del registro unificado (simetría mutua): registrar
        # ↔ desregistrar (inventario) o aislar ↔ desaislar / bloquear ↔
        # desbloquear / deshabilitar ↔ habilitar (contención).
        return _guarded_write(self.cfg, self.ar, self._inverse_type, target, params)


#: Tipos despachables por la capa unificada: las dos sondas del registro de
#: inventario + la contención con endpoint de active-response en Wazuh (yara
#: queda fuera: requiere un backend YARA aparte).
_MANAGER_TYPES = (
    "register_probe",
    "unregister_probe",
    "isolate_host",
    "unisolate_host",
    "block_indicator",
    "unblock_indicator",
    "disable_account",
    "enable_account",
)


def build_wazuh_manager_registry(
    cfg: WazuhConfig, ar: ActiveResponseConfig
) -> dict[str, WazuhManagerAdapter]:
    """Mapa ``action_type -> adaptador`` de la capa unificada del manager: lo
    que una superficie de ejecución inyecta en la ``ApprovalGate`` (espejo de
    Blood: ``serve`` monta ``WazuhManager(wazuh_cfg, ar_cfg)``; fuera, las
    escrituras reales no se montan — denegar por defecto)."""
    return {
        action_type: WazuhManagerAdapter(cfg, ar, action_type)
        for action_type in _MANAGER_TYPES
    }
