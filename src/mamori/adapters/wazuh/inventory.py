"""Escrituras de inventario del manager Wazuh: alta/baja de sondas.

Capa de **acción** (nivel 2) del adaptador Wazuh: ``register_probe``
(POST /agents) y ``unregister_probe`` (resolución por nombre + DELETE
/agents/{id}). Solo se ejecutan a través de la ``ApprovalGate`` tras
aprobación humana y pasar el motor de políticas; fuera de la puerta no hay
escritura (denegar por defecto — el puerto de lectura ``client`` sigue sin
permiso de escritura).

La clave que el manager devuelve al crear un agente es un secreto: nunca se
registra ni se devuelve — el resultado solo lleva ``id`` + ``outcome``.

Los fallos se propagan como los errores tipados del adaptador Wazuh
(``WazuhWriteDeniedError``, ``WazuhHttpError``, ``WazuhBadResponseError``,
``WazuhRequestError``/``WazuhResponseError``): quien ejecuta ve el fallo
tipado, nunca un resultado fingido. (En Blood la interfaz de ActionAdapter
los mapea a ``AdapterError.Failed``; el ABC de Python no declara tipos de
error y la taxonomía del propio adaptador ya es tipada.)

El transporte es la misma costura ``client._send`` (httpx en producción,
stub determinista en pruebas).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from mamori.adapters.action.base import ActionAdapter
from mamori.adapters.wazuh import client
from mamori.adapters.wazuh.client import (
    WazuhBadResponseError,
    WazuhConfig,
    WazuhWriteDeniedError,
    authenticate,
    read,
)
from mamori.core.action import get_registration_spec, is_registration_reversible


@dataclass(frozen=True)
class ProbeResult:
    """Resultado de una escritura de inventario: solo el id del agente.

    La clave que el manager devuelve en la respuesta es un secreto: nunca se
    registra ni se devuelve (se descarta aquí). ``outcome``: "registered" |
    "removed".
    """

    id: str
    outcome: str


def _parse_created_id(text: str) -> str:
    """Parsea el id del agente creado (POST /agents). El shape de la
    respuesta depende del despliegue (4.x/5.x: data.id + data.key); la key
    se descarta (secreto). Sin data.id: contrato roto → BadResponse."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise WazuhBadResponseError(
            "la respuesta de registro del agente no es JSON válido"
        ) from exc
    if not isinstance(doc, dict):
        raise WazuhBadResponseError("respuesta de registro del agente sin data")
    data = doc.get("data")
    if data is None:
        raise WazuhBadResponseError("respuesta de registro del agente sin data")
    agent_id = client._node_id(data)
    if agent_id is None:
        raise WazuhBadResponseError("respuesta de registro del agente sin data.id")
    return agent_id


def register_probe(cfg: WazuhConfig, token: str, name: str, ip: str | None) -> ProbeResult:
    """Registra una sonda en el inventario del manager (POST /agents).

    Denegar por defecto: sin host configurado no hay escritura
    (``WazuhWriteDeniedError``). Sin ip se envía "any" explícito — el
    default documentado de Wazuh — para no mandar null.
    """
    if not cfg.host:
        raise WazuhWriteDeniedError(
            "manager Wazuh no configurado (MAMORI_WAZUH_HOST)"
        )
    status, body = client._send(
        "POST",
        f"https://{cfg.host}:{cfg.port}/agents",
        headers={"Authorization": f"Bearer {token}"},
        json_body={"name": name, "ip": ip if ip is not None else "any"},
        verify_ssl=cfg.verify_ssl,
    )
    client._check_status(status)
    text = client._decode_body(body)
    return ProbeResult(id=_parse_created_id(text), outcome="registered")


def _resolve_agent_id(cfg: WazuhConfig, token: str, name: str) -> str:
    """Resuelve el id de un agente por su nombre (GET /agents/name/{name}).

    El shape depende del despliegue (documentado): objeto único con id o
    lista en affected_items. Ninguno → ``WazuhBadResponseError`` (contrato
    roto o sonda sin registrar).
    """
    text = read(cfg, token, f"agents/name/{name}", [])
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise WazuhBadResponseError(
            "la respuesta de búsqueda por nombre no es JSON válido"
        ) from exc
    if not isinstance(doc, dict):
        raise WazuhBadResponseError("respuesta de búsqueda por nombre sin data")
    data = doc.get("data")
    if data is None:
        raise WazuhBadResponseError("respuesta de búsqueda por nombre sin data")
    if not isinstance(data, dict):
        raise WazuhBadResponseError(
            "respuesta de búsqueda por nombre sin id ni affected_items"
        )
    # Shape 1: objeto único con id.
    agent_id = client._node_id(data)
    if agent_id is not None:
        return agent_id
    # Shape 2: lista (affected_items).
    items = data.get("affected_items")
    if not isinstance(items, list):
        raise WazuhBadResponseError(
            "respuesta de búsqueda por nombre sin id ni affected_items"
        )
    if not items:
        raise WazuhBadResponseError(f"sonda no registrada en el manager: {name}")
    agent_id = client._node_id(items[0])
    if agent_id is None:
        raise WazuhBadResponseError("respuesta de búsqueda por nombre sin id")
    return agent_id


def _remove_agent(cfg: WazuhConfig, token: str, agent_id: str) -> str:
    """Retira un agente del inventario del manager (DELETE /agents/{id}).

    El 2xx es la confirmación; el cuerpo no se parsea (el id ya se
    conoce). El endpoint depende del despliegue (4.x: DELETE /agents/{id}).
    """
    status, _body = client._send(
        "DELETE",
        f"https://{cfg.host}:{cfg.port}/agents/{agent_id}",
        headers={"Authorization": f"Bearer {token}"},
        verify_ssl=cfg.verify_ssl,
    )
    client._check_status(status)
    return agent_id


def _inventory_write(
    cfg: WazuhConfig, action_type: str, params: dict[str, Any] | None
) -> dict[str, Any]:
    """Escritura de inventario despachada por tipo (register/unregister).

    Denegar por defecto: sin host configurado o tipo desconocido →
    ``WazuhWriteDeniedError``. Cada llamada autentica contra el manager.

    ``params`` es exactamente lo que la escritura consume: ``name`` (el
    nombre de la sonda, obligatorio) e ``ip`` (opcional; sin ella Wazuh usa
    su default "any"). Params ilegibles o sin name → ``WazuhBadResponseError``.
    """
    if not cfg.host:
        raise WazuhWriteDeniedError(
            "manager Wazuh no configurado (MAMORI_WAZUH_HOST)"
        )
    if action_type not in ("register_probe", "unregister_probe"):
        raise WazuhWriteDeniedError(
            f"tipo de escritura de inventario desconocido: {action_type}"
        )
    if not isinstance(params, dict):
        raise WazuhBadResponseError("parámetros de sonda ilegibles")
    name = params.get("name")
    if not isinstance(name, str) or not name:
        raise WazuhBadResponseError("parámetros de sonda sin name")
    ip = params.get("ip")
    if ip is not None and not isinstance(ip, str):
        raise WazuhBadResponseError("parámetros de sonda ilegibles")
    token = authenticate(cfg)
    if action_type == "register_probe":
        result = register_probe(cfg, token, name, ip)
    else:
        agent_id = _resolve_agent_id(cfg, token, name)
        _remove_agent(cfg, token, agent_id)
        result = ProbeResult(id=agent_id, outcome="removed")
    return {"id": result.id, "outcome": result.outcome}


class WazuhInventoryAdapter(ActionAdapter):
    """Capa de acción de inventario Wazuh (register_probe ↔ unregister_probe).

    Las escrituras solo llegan aquí a través de la ``ApprovalGate`` (aprobación
    humana + política). ``target`` llega como el nombre de la sonda: la
    escritura consume ``params`` (name + ip).

    Denegar por defecto: un tipo fuera del registro de inventario rehúsa la
    construcción (``ValueError`` — espejo del NoAdapter de Blood: el
    adaptador solo existe para tipos registrados; la contención no pasa por
    esta capa).

    La clave que el manager devuelve al crear un agente nunca sale del
    módulo: el resultado solo lleva id + outcome.
    """

    def __init__(self, cfg: WazuhConfig, action_type: str):
        spec = get_registration_spec(action_type)
        if spec is None:
            raise ValueError(f"tipo de acción no registrado: {action_type}")
        self.cfg = cfg
        self.action_type = action_type
        self._inverse_type = spec.inverse_type

    @property
    def reversible(self) -> bool:
        return is_registration_reversible(self.action_type)

    def execute(self, target: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return _inventory_write(self.cfg, self.action_type, params)

    def reverse(self, target: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        # La inversa sale del registro de inventario (simetría mutua):
        # registrar ↔ desregistrar.
        return _inventory_write(self.cfg, self._inverse_type, params)


def build_inventory_registry(cfg: WazuhConfig) -> dict[str, WazuhInventoryAdapter]:
    """Mapa ``action_type -> adaptador`` para las escrituras de inventario
    (register/unregister): lo que una superficie de ejecución inyecta en la
    ``ApprovalGate`` (espejo de Blood: fuera de serve las sondas solo se
    proponen, no se ejecutan)."""
    return {
        action_type: WazuhInventoryAdapter(cfg, action_type)
        for action_type in ("register_probe", "unregister_probe")
    }
