"""Adaptador de Wazuh — consultas al API del SIEM (puerto tipado de
``WazuhAdapter`` en ``adapters/cliente.py``, v0.1).

Nivel 0: solo lectura. La escritura al SIEM no existe: denegar por defecto
(``write`` siempre falla) — las acciones de nivel 2 pasan por ApprovalGate con
un adaptador de acción. Las funciones son puras sobre configuración y texto;
el transporte es ``_send`` (httpx en producción, stub determinista en
pruebas — espejo de la capa ``http.Client`` de Blood: Live en producción,
Client.Stub en pruebas).

Autenticación: POST a /security/user/auth con usuario/contraseña; la
respuesta trae el token en data.token. El original cacheaba el token en la
instancia (``self._token``); aquí la función devuelve el token y quien llama
lo reutiliza en cada lectura (autenticar una vez, reutilizar — el cache vivo
pasa a ser del llamador).

``verify_ssl`` del original (certificados autofirmados del homelab) vive en
``WazuhConfig``: en Blood lo atiende la capa de transporte (TLS de
http.Client.Live); en Python el adaptador posee el transporte httpx, así que
el knob vive aquí. False existe solo para el homelab; en producción la
verificación queda activada.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode

#: Timeout del transporte vivo (segundos).
DEFAULT_TIMEOUT = 30.0


class WazuhError(Exception):
    """Error del adaptador Wazuh (tipados: denegar por defecto)."""


class WazuhHttpError(WazuhError):
    """El servidor respondió con un status no-2xx (raise_for_status del
    original; espejo de ``WazuhError.Http`` de Blood)."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


class WazuhBadResponseError(WazuhError):
    """El cuerpo de la respuesta no se pudo leer/parsear (espejo de
    ``WazuhError.BadResponse`` de Blood)."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


class WazuhWriteDeniedError(WazuhError):
    """La escritura al SIEM no existe en el adaptador de nivel 0 (espejo de
    ``WazuhError.WriteDenied`` de Blood; fiel al PermissionError del
    ``write()`` original)."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


class WazuhTransportError(WazuhError):
    """Fallo de red contra el manager (espejo de ``http.ClientError`` de
    Blood, que en Python queda bajo el paraguas tipado del adaptador)."""


class WazuhRequestError(WazuhTransportError):
    """No se pudo contactar al manager Wazuh (espejo de
    ``http.ClientError.Request``)."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


class WazuhResponseError(WazuhTransportError):
    """Respuesta de red ilegible del manager (espejo de
    ``http.ClientError.Response``)."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class WazuhConfig:
    """Configuración del adaptador (host + puerto + credenciales de la API)."""

    #: Host del manager Wazuh (sin esquema ni barra final).
    host: str
    #: Puerto de la API (el original usaba 55000).
    port: int = 55_000
    #: Usuario de la API (el original: "mamori").
    user: str = "mamori"
    #: Contraseña del usuario.
    password: str = ""
    #: Verificación TLS: False solo para certificados autofirmados del
    #: homelab (fiel al ``verify_ssl`` del original); en producción True.
    verify_ssl: bool = False


def _send(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
    verify_ssl: bool = True,
) -> tuple[int, bytes]:
    """Transporte vivo (httpx) — espejo de la capa ``http.Client`` de Blood.

    Las pruebas sustituyen esta costura por un stub determinista (sin red).
    Los fallos de red son tipados: fase de conexión → ``WazuhRequestError``;
    fase de respuesta → ``WazuhResponseError`` (espejo de
    ``http.ClientError``).
    """
    import httpx

    try:
        resp = httpx.request(
            method,
            url,
            headers=headers,
            json=json_body,
            timeout=DEFAULT_TIMEOUT,
            verify=verify_ssl,
        )
    except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
        raise WazuhRequestError(f"no se pudo contactar al manager Wazuh: {exc}") from exc
    except httpx.HTTPError as exc:
        raise WazuhResponseError(
            f"respuesta de red ilegible del manager Wazuh: {exc}"
        ) from exc
    return resp.status_code, resp.content


def _decode_body(body: bytes) -> str:
    """Decodifica el cuerpo de la respuesta como UTF-8; cuerpo no-UTF8 →
    BadResponse tipado (denegar por defecto en vez de interpretar basura)."""
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise WazuhBadResponseError("el cuerpo de la respuesta no es UTF-8") from exc


def _check_status(status: int) -> None:
    """Status no-2xx → WazuhHttpError (misma disciplina en toda la API)."""
    if not 200 <= status < 300:
        raise WazuhHttpError(status, f"el servidor respondió con status {status}")


def authenticate(cfg: WazuhConfig) -> str:
    """Autentica contra el API y devuelve el token (fiel a ``_ensure_auth``).

    Denegar por defecto: status no-2xx es ``WazuhHttpError``; una respuesta
    ilegible o sin token es ``WazuhBadResponseError`` (el original moría con
    KeyError — aquí es un error tipado, nunca un token vacío que el adaptador
    podría usar como si fuera válido).
    """
    status, body = _send(
        "POST",
        f"https://{cfg.host}:{cfg.port}/security/user/auth",
        json_body={"username": cfg.user, "password": cfg.password},
        verify_ssl=cfg.verify_ssl,
    )
    _check_status(status)
    text = _decode_body(body)
    try:
        reply = json.loads(text)
    except json.JSONDecodeError as exc:
        raise WazuhBadResponseError("respuesta de autenticación ilegible") from exc
    # Fiel al decode tipado <AuthReply>: sin data o token que no es cadena es
    # contrato roto (el original moría con KeyError).
    if not isinstance(reply, dict):
        raise WazuhBadResponseError("respuesta de autenticación ilegible")
    data = reply.get("data")
    if not isinstance(data, dict):
        raise WazuhBadResponseError("respuesta de autenticación ilegible")
    token = data.get("token")
    if not isinstance(token, str):
        raise WazuhBadResponseError("respuesta de autenticación ilegible")
    # Denegar por defecto: un token vacío no es una credencial válida (el
    # original lo usaba como si lo fuera y el siguiente GET fallaba con 401).
    if not token:
        raise WazuhBadResponseError("respuesta de autenticación sin token")
    return token


def read(cfg: WazuhConfig, token: str, query: str, params: list[tuple[str, str]]) -> str:
    """GET a una ruta de la API con el token Bearer (``read`` del original).

    La query es la ruta completa de la API (``alerts/001``, ``agents``);
    llega de datos internos, no del usuario final, como en el original.
    params se añaden codificados (fiel a ``params=dict`` de httpx:
    percent-encoding RFC 3986).
    """
    url = f"https://{cfg.host}:{cfg.port}/{query}"
    if params:
        url += "?" + urlencode(params, quote_via=quote)
    status, body = _send(
        "GET",
        url,
        headers={"Authorization": f"Bearer {token}"},
        verify_ssl=cfg.verify_ssl,
    )
    _check_status(status)
    return _decode_body(body)


def get_alert(cfg: WazuhConfig, token: str, alert_id: str) -> str:
    """Lee una alerta por su id (``get_alert`` del original:
    ``read("alerts/<id>")``). Devuelve el cuerpo crudo (fiel al puerto de
    Blood: el texto que devolvió el manager, sin re-interpretar)."""
    return read(cfg, token, f"alerts/{alert_id}", [])


def write() -> None:
    """Escritura al SIEM: DENEGADO por defecto (fiel al ``write()`` del
    original, que lanzaba PermissionError). Las acciones de respuesta
    requieren un adaptador de nivel 2 con aprobación humana."""
    raise WazuhWriteDeniedError(
        "este adaptador no tiene permisos de escritura; las acciones de "
        "respuesta requieren un adaptador de nivel 2 con aprobación humana"
    )


# ---------------------------------------------------------------------------
# Assets afectados: lista de agentes del manager (GET /agents)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WazuhAgent:
    """Asset afectado (agente) reportado por el manager Wazuh.

    ``GET /agents`` no siempre reporta todos los campos (depende de la
    versión y del despliegue): los identificadores (id, name, status) son el
    contrato mínimo; el resto es opcional — el adaptador no adivina: lo que
    el manager no reporta queda ``None``. La identidad completa de la
    máquina (usuario inicio de sesión, IP, MAC) la completa la telemetría
    del indexer (syscollector/auditoría), ver ``mamori.telemetry``.
    """

    #: Identificador del agente (la API lo devuelve como cadena, p. ej. "001").
    id: str
    #: Nombre del agente (hostname).
    name: str
    #: Estado reportado (active, never_connected, disconnected...).
    status: str
    #: Usuario conectado (si el despliegue lo reporta).
    user: str | None = None
    #: Última IP conocida (si el despliegue la reporta).
    ip: str | None = None
    #: Dirección MAC (si el despliegue la reporta).
    mac: str | None = None
    #: Nombre del sistema operativo (``os.name`` del agente).
    os_name: str | None = None
    #: Versión del sistema operativo (``os.version`` del agente).
    os_version: str | None = None
    #: Versión del agente Wazuh.
    version: str | None = None
    #: Último keepalive (``dateAddLastKeepAlive``).
    last_keepalive: str | None = None


def _node_str(node: Any, key: str) -> str | None:
    """Lee un campo de texto de un nodo JSON (ausente o no-cadena → None)."""
    if not isinstance(node, dict):
        return None
    value = node.get(key)
    return value if isinstance(value, str) else None


def _node_id(node: Any) -> str | None:
    """Lee el id de un agente: la API lo devuelve como cadena ("001"); el
    respaldo numérico (versiones que lo devuelven como número) se formatea."""
    if not isinstance(node, dict):
        return None
    value = node.get("id")
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return None


def _parse_agent(item: Any) -> WazuhAgent | None:
    """Parsea un elemento de ``affected_items`` en WazuhAgent. Denegar por
    defecto: un elemento sin id o sin name no identifica el asset — se
    descarta (None), nunca se rellena con datos inventados."""
    agent_id = _node_id(item)
    if agent_id is None:
        return None
    name = _node_str(item, "name")
    if name is None:
        return None
    os_node = item.get("os") if isinstance(item, dict) else None
    status = _node_str(item, "status")
    return WazuhAgent(
        id=agent_id,
        name=name,
        status=status if status is not None else "",
        user=_node_str(item, "user"),
        ip=_node_str(item, "ip"),
        mac=_node_str(item, "mac"),
        os_name=_node_str(os_node, "name"),
        os_version=_node_str(os_node, "version"),
        version=_node_str(item, "version"),
        last_keepalive=_node_str(item, "dateAddLastKeepAlive"),
    )


def get_agents(cfg: WazuhConfig, token: str, limit: int) -> list[WazuhAgent]:
    """Lee la lista de assets afectados (agentes) del manager.

    ``GET /agents?limit=N``: parsea ``data.affected_items``. Denegar por
    defecto: cuerpo no-UTF8 o JSON ilegible son BadResponse; una respuesta
    sin ``data.affected_items`` también es BadResponse (el manager siempre
    devuelve esa estructura — su ausencia es un contrato roto, no una lista
    vacía). Los elementos que no identifican el asset (sin id/name) se
    descartan.
    """
    text = read(cfg, token, "agents", [("limit", str(limit))])
    try:
        root = json.loads(text)
    except json.JSONDecodeError as exc:
        raise WazuhBadResponseError("la respuesta de agentes no es JSON válido") from exc
    data = root.get("data") if isinstance(root, dict) else None
    if data is None:
        raise WazuhBadResponseError("respuesta de agentes sin data")
    items = data.get("affected_items") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise WazuhBadResponseError("respuesta de agentes sin data.affected_items")
    agents: list[WazuhAgent] = []
    for item in items:
        agent = _parse_agent(item)
        if agent is not None:
            agents.append(agent)
    return agents


def wazuh_config_from_env() -> WazuhConfig:
    """Configuración de producción leída del entorno (MAMORI_WAZUH_HOST/PORT/
    USER/PASSWORD). Denegar por defecto: host vacío → las escrituras rehúsan.
    Puerto ilegible → default documentado (55000; no se adivina otro)."""
    port_raw = os.environ.get("MAMORI_WAZUH_PORT", "")
    port = 55_000
    if port_raw:
        try:
            parsed = int(port_raw)
        except ValueError:
            parsed = 55_000  # puerto ilegible → default documentado
        if parsed > 0:
            port = parsed
    return WazuhConfig(
        host=os.environ.get("MAMORI_WAZUH_HOST", ""),
        port=port,
        user=os.environ.get("MAMORI_WAZUH_USER", "") or "mamori",
        password=os.environ.get("MAMORI_WAZUH_PASSWORD", ""),
    )
