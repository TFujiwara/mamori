"""Telemetría de PCs — identidad de endpoint y ciclo de software desde el
indexer de Wazuh.

El manager Wazuh (``mamori.adapters.wazuh``) reporta agentes y alertas; la
identidad de la máquina (usuario conectado, IP, MAC) y el ciclo de software
(descarga de repos, instalaciones, actualizaciones, borrados) viven en el
indexer como documentos de syscollector/auditoría. Este módulo consulta ese
almacén a través del adaptador de solo lectura (``mamori.adapters.opensearch``):
lectura nivel 0, denegar por defecto — los campos que el despliegue no
reporta quedan ``None``; nunca se fabrican datos.

El mapeo de campos (``agent.id``, ``hostname``, ``user.name``, ``host.ip``,
``host.mac``, ``package.action``, ``package.name``, ``@timestamp``) es el
habitual en despliegues Wazuh con syscollector; los despliegues con
decodificaciones personalizadas ajustan el índice y, si hiciera falta, este
mapeo. Las consultas se construyen aquí y pasan por el adaptador: el
transporte (``_send``) y las credenciales son del adaptador.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any

from mamori.adapters.opensearch import OpenSearchConfig, search

if TYPE_CHECKING:
    # Import local en las funciones que lo construyen: el paquete ``mamori.agents``
    # importa ``mamori.telemetry`` (vía prevention), así que un import de
    # módulo aquí cerraría el ciclo.
    from mamori.agents import TelemetryDatum


class TelemetryError(Exception):
    """Error de la telemetría (tipados, denegar por defecto)."""


class TelemetryBadAgentIdError(TelemetryError):
    """El identificador de agente rompería la serialización JSON de la
    consulta (comillas, barra invertida o bytes de control): no se interpola
    datos que rompen el query."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


class TelemetryBadBodyError(TelemetryError):
    """La respuesta del indexer no es JSON legible o no trae hits."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class TelemetryConfig:
    """Configuración de la telemetría: conexión al indexer + nombres de
    índice. Los nombres de índice dependen de la configuración syscollector
    del despliegue (p. ej. "wat-syscollector", "wat-logs-*")."""

    #: Conexión al indexer (adaptador OpenSearch de solo lectura).
    store: OpenSearchConfig
    #: Índice de identidad de endpoints (syscollector/auditoría).
    assets_index: str
    #: Índice de eventos de software (paquetes: descargas, updates,
    #: instalaciones, borrados).
    packages_index: str


@dataclass(frozen=True)
class AgentAsset:
    """Asset de endpoint reportado por la telemetría del indexer."""

    #: Identificador del agente (agent.id del documento).
    agent_id: str
    #: Nombre de host reportado.
    hostname: str | None = None
    #: Usuario conectado reportado.
    user: str | None = None
    #: IP del endpoint reportada.
    ip: str | None = None
    #: Dirección MAC reportada.
    mac: str | None = None


@dataclass(frozen=True)
class PackageEvent:
    """Evento de software (descarga de repos, instalación, actualización,
    borrado) reportado por la telemetría del indexer."""

    #: Identificador del agente.
    agent_id: str
    #: Acción del evento (tal como la reporta el despliegue: download,
    #: install, update, remove...).
    action: str
    #: Nombre del paquete.
    name: str
    #: Versión del paquete (si el documento la reporta).
    version: str | None = None
    #: Marca temporal del evento (si el documento la trae).
    timestamp: str | None = None


def _check_json_safe(s: str) -> None:
    """Denegar por defecto: bytes que romperían la serialización JSON de la
    consulta (comilla, barra invertida, control < 0x20). El id llega del
    manager (datos internos), pero la consulta se interpola y un id roto
    corrompe el query en vez de fallar limpiamente."""
    for ch in s:
        if ch == '"' or ch == "\\" or ord(ch) < 0x20:
            raise TelemetryBadAgentIdError(
                "el id del agente contiene caracteres que romperían la "
                "consulta JSON"
            )


def _build_query(agent_id: str, limit: int) -> str:
    """Cuerpo de consulta del indexer: filtro por agent.id, documentos más
    recientes primero."""
    _check_json_safe(agent_id)
    return json.dumps(
        {
            "size": limit,
            "query": {"bool": {"filter": [{"term": {"agent.id": agent_id}}]}},
            "sort": [{"@timestamp": {"order": "desc"}}],
        }
    )


def build_asset_query(agent_id: str, limit: int) -> str:
    """Consulta del indexer para los assets de un agente: filtro por
    agent.id, documentos más recientes primero."""
    return _build_query(agent_id, limit)


def build_package_query(agent_id: str, limit: int) -> str:
    """Consulta del indexer para los eventos de software de un agente: mismo
    filtro, mismos ordenamientos; el análisis (descargas vs updates) lo hace
    el agente sobre los eventos crudos."""
    return _build_query(agent_id, limit)


def _opt_str(source: Any, key: str) -> str | None:
    """Lee un campo de texto opcional de un ``_source`` (ausente o no-cadena
    → None: nunca se inventa)."""
    if not isinstance(source, dict):
        return None
    value = source.get(key)
    return value if isinstance(value, str) else None


def _str_field(source: Any, k1: str, k2: str) -> str | None:
    """Lee el primer campo de texto presente entre dos claves alternativas."""
    first = _opt_str(source, k1)
    if first is not None:
        return first
    return _opt_str(source, k2)


def _agent_id_of(source: Any) -> str | None:
    """Identificador de agente de un ``_source``: ``agent.id`` anidado
    (cadena o número) con respaldo plano (``agent_id``). None si el documento
    no identifica agente: se descarta, nunca se rellena."""
    if not isinstance(source, dict):
        return None
    if "agent" in source:
        agent = source["agent"]
        if isinstance(agent, dict):
            value = agent.get("id")
            if isinstance(value, str):
                return value
            if isinstance(value, int) and not isinstance(value, bool):
                return str(value)
        return None
    return _opt_str(source, "agent_id")


def _hits(body: str) -> list[Any]:
    """Extrae el array ``hits.hits`` de una respuesta de ``_search``.
    Denegar por defecto: JSON ilegible o respuesta sin hits son BadBody."""
    try:
        root = json.loads(body)
    except json.JSONDecodeError as exc:
        raise TelemetryBadBodyError(
            "la respuesta del indexer no es JSON válido"
        ) from exc
    if not isinstance(root, dict) or "hits" not in root:
        raise TelemetryBadBodyError("respuesta del indexer sin hits")
    hits_node = root["hits"]
    items = hits_node.get("hits") if isinstance(hits_node, dict) else None
    if not isinstance(items, list):
        raise TelemetryBadBodyError("respuesta del indexer sin hits.hits")
    return items


def parse_assets(body: str) -> list[AgentAsset]:
    """Parsea la respuesta de un ``_search`` de assets: un AgentAsset por
    documento identificable. Denegar por defecto: JSON ilegible o respuesta
    sin hits son BadBody; documentos sin ``_source`` o sin agente
    identificable se descartan; campos ausentes quedan None."""
    assets: list[AgentAsset] = []
    for hit in _hits(body):
        if not isinstance(hit, dict):
            continue
        source = hit.get("_source")
        if not isinstance(source, dict):
            continue
        agent_id = _agent_id_of(source)
        if agent_id is None:
            continue
        assets.append(
            AgentAsset(
                agent_id=agent_id,
                hostname=_str_field(source, "hostname", "host.name"),
                user=_str_field(source, "user.name", "user"),
                ip=_str_field(source, "host.ip", "agent.ip"),
                mac=_str_field(source, "host.mac", "mac"),
            )
        )
    return assets


def parse_packages(body: str) -> list[PackageEvent]:
    """Parsea la respuesta de un ``_search`` de software: un PackageEvent por
    documento identificable con acción y nombre. Denegar por defecto:
    documentos sin agente, sin acción o sin paquete se descartan (no se puede
    citar un evento que no se puede clasificar)."""
    events: list[PackageEvent] = []
    for hit in _hits(body):
        if not isinstance(hit, dict):
            continue
        source = hit.get("_source")
        if not isinstance(source, dict):
            continue
        agent_id = _agent_id_of(source)
        if agent_id is None:
            continue
        action = _str_field(source, "package.action", "event.action")
        if action is None:
            continue
        name = _str_field(source, "package.name", "package")
        if name is None:
            continue
        events.append(
            PackageEvent(
                agent_id=agent_id,
                action=action,
                name=name,
                version=_opt_str(source, "package.version"),
                timestamp=_str_field(source, "@timestamp", "timestamp"),
            )
        )
    return events


def fetch_assets(cfg: TelemetryConfig, agent_id: str) -> list[AgentAsset]:
    """Lee los assets de un agente desde el indexer (syscollector/auditoría)."""
    body = build_asset_query(agent_id, 50)
    raw = search(cfg.store, cfg.assets_index, body)
    return parse_assets(raw)


def fetch_packages(cfg: TelemetryConfig, agent_id: str) -> list[PackageEvent]:
    """Lee los eventos de software de un agente desde el indexer (descargas
    de repos, instalaciones, actualizaciones, borrados)."""
    body = build_package_query(agent_id, 100)
    raw = search(cfg.store, cfg.packages_index, body)
    return parse_packages(raw)


def _json_compact(value: Any) -> str:
    """JSON compacto (sin espacios de más): la serialización que cita el
    agente (misma disciplina que ``std.json.encode`` de Blood)."""
    return json.dumps(value, separators=(",", ":"))


def assets_to_datums(assets: list[AgentAsset]) -> list[TelemetryDatum]:
    """Convierte assets a TelemetryDatum para el agente lector (key/value con
    procedencia: el agente cita el dato serializado, no lo reinterpret — el
    mismo contrato que la alerta cruda de Wazuh)."""
    from mamori.agents import TelemetryDatum

    return [
        TelemetryDatum(key="asset", value=_json_compact(asdict(asset)))
        for asset in assets
    ]


def packages_to_datums(events: list[PackageEvent]) -> list[TelemetryDatum]:
    """Convierte eventos de software a TelemetryDatum (mismo contrato)."""
    from mamori.agents import TelemetryDatum

    return [
        TelemetryDatum(key="software", value=_json_compact(asdict(event)))
        for event in events
    ]
