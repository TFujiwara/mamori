"""Tests de la telemetría de PCs (assets + eventos de software desde el
indexer).

Sin red: stub determinista del transporte OpenSearch y cuerpos JSON fijos
para los parsers puros. Denegar por defecto: ids que rompen la consulta,
JSON ilegible y documentos que no identifican el evento se rechazan o
descartan — nunca se fabrican datos.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import pytest

from mamori.adapters.opensearch import OpenSearchConfig
from mamori.adapters.opensearch import client as opensearch_client
from mamori.telemetry import (
    TelemetryBadAgentIdError,
    TelemetryBadBodyError,
    TelemetryConfig,
    assets_to_datums,
    build_asset_query,
    build_package_query,
    fetch_assets,
    fetch_packages,
    packages_to_datums,
    parse_assets,
    parse_packages,
)

# ── Andamiaje ─────────────────────────────────────────────────────────────────


def _cfg() -> TelemetryConfig:
    """Config de prueba del indexer (sin credenciales, base propia)."""
    return TelemetryConfig(
        store=OpenSearchConfig(base="https://search.local:9200"),
        assets_index="wat-syscollector",
        packages_index="wat-logs",
    )


class _StubSend:
    """Stub determinista del transporte (espejo de Client.Stub): rutas
    (método, ruta exacta, status, cuerpo) y registro de peticiones."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.routes: list[tuple[str, str, int, bytes]] = []

    def route(self, method: str, path: str, status: int, body: str) -> None:
        self.routes.append((method, path, status, body.encode("utf-8")))

    def __call__(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: str | None = None,
        timeout_s: float = 30.0,
        verify_ssl: bool = True,
    ) -> tuple[int, bytes]:
        self.requests.append({"method": method, "url": url, "body": body})
        path = urlsplit(url).path
        for m, p, status, resp_body in self.routes:
            if m == method and p == path:
                return status, resp_body
        raise AssertionError(f"ruta no stubbeada: {method} {path}")


@pytest.fixture
def stub(monkeypatch: pytest.MonkeyPatch) -> _StubSend:
    s = _StubSend()
    monkeypatch.setattr(opensearch_client, "_send", s)
    return s


# ── Consultas ────────────────────────────────────────────────────────────────


def test_build_asset_query_filtra_por_agent_id() -> None:
    q = build_asset_query("001", 25)
    # El query lleva el tamaño, el filtro por agente y el orden recientes.
    assert '"size": 25' in q
    assert '"term": {"agent.id": "001"}' in q
    assert '"sort": [{"@timestamp": {"order": "desc"}}]' in q


def test_id_que_romperia_el_json_es_bad_agent_id() -> None:
    # Denegar por defecto: comillas y barra invertida corrompen el query.
    with pytest.raises(TelemetryBadAgentIdError):
        build_asset_query('00"1', 10)
    with pytest.raises(TelemetryBadAgentIdError):
        build_package_query("a\\b", 10)


# ── Parsers puros ────────────────────────────────────────────────────────────


def test_parse_assets_lee_identidad_y_descarta_lo_no_identificable() -> None:
    body = (
        '{"hits": {"hits": ['
        '{"_source": {"agent": {"id": "001"}, "hostname": "prod-web-server",'
        ' "user.name": "admin", "host.ip": "10.0.0.15",'
        ' "host.mac": "52:54:00:12:34:56"}},'
        ' {"_source": {"agent": {"id": 7}, "hostname": "db-01"}},'
        ' {"_source": {"sin-agente": true}},'
        ' {"sin_source": true}'
        '], "total": {"value": 4}}}'
    )
    assets = parse_assets(body)
    # Documento completo: identidad entera.
    assert len(assets) == 2
    assert assets[0].agent_id == "001"
    assert assets[0].hostname == "prod-web-server"
    assert assets[0].user == "admin"
    assert assets[0].ip == "10.0.0.15"
    assert assets[0].mac == "52:54:00:12:34:56"
    # agent.id numérico se formatea; campos ausentes quedan None.
    assert assets[1].agent_id == "7"
    assert assets[1].user is None
    assert assets[1].ip is None
    assert assets[1].mac is None


def test_parse_packages_lee_eventos_y_descarta_lo_no_clasificable() -> None:
    body = (
        '{"hits": {"hits": ['
        '{"_source": {"agent": {"id": "001"}, "package.action": "update",'
        ' "package.name": "openssl", "package.version": "3.0.11",'
        ' "@timestamp": "2024-06-01T10:00:00Z"}},'
        ' {"_source": {"agent": {"id": "001"}, "package.name": "sin-accion"}},'
        ' {"_source": {"agent": {"id": "001"}, "package.action": "install"}}'
        '], "total": {"value": 3}}}'
    )
    events = parse_packages(body)
    # Solo el evento con agente + acción + nombre se cita.
    assert len(events) == 1
    assert events[0].agent_id == "001"
    assert events[0].action == "update"
    assert events[0].name == "openssl"
    assert events[0].version == "3.0.11"
    assert events[0].timestamp == "2024-06-01T10:00:00Z"


def test_json_ilegible_o_sin_hits_es_bad_body() -> None:
    with pytest.raises(TelemetryBadBodyError):
        parse_assets("esto-no-es-json")
    with pytest.raises(TelemetryBadBodyError):
        parse_packages('{"error": "no hits"}')


# ── Fetch sobre el transporte ───────────────────────────────────────────────


def test_fetch_consulta_los_indices_configurados(stub: _StubSend) -> None:
    stub.route(
        "POST",
        "/wat-syscollector/_search",
        200,
        '{"hits": {"hits": [{"_source": {"agent": {"id": "001"},'
        ' "hostname": "prod-web-server", "user.name": "admin",'
        ' "host.ip": "10.0.0.15", "host.mac": "52:54:00:12:34:56"}}]}}',
    )
    stub.route(
        "POST",
        "/wat-logs/_search",
        200,
        '{"hits": {"hits": [{"_source": {"agent": {"id": "001"},'
        ' "package.action": "download", "package.name": "kernel-update",'
        ' "package.version": "6.5.0"}}]}}',
    )
    assets = fetch_assets(_cfg(), "001")
    assert len(assets) == 1
    assert assets[0].ip == "10.0.0.15"
    events = fetch_packages(_cfg(), "001")
    assert len(events) == 1
    assert events[0].action == "download"
    assert events[0].name == "kernel-update"
    # El transporte es POST _search del adaptador sobre la base configurada.
    assert stub.requests[0]["url"] == "https://search.local:9200/wat-syscollector/_search"
    assert stub.requests[1]["url"] == "https://search.local:9200/wat-logs/_search"


# ── Datums con procedencia ───────────────────────────────────────────────────


def test_los_datums_llevan_procedencia_para_el_lector() -> None:
    assets = parse_assets(
        '{"hits": {"hits": [{"_source": {"agent": {"id": "001"},'
        ' "user.name": "admin", "host.ip": "10.0.0.15"}}]}}'
    )
    datums = assets_to_datums(assets)
    assert len(datums) == 1
    assert datums[0].key == "asset"
    # El valor es el dato serializado (el agente cita, no reinterpret).
    assert '"agent_id":"001"' in datums[0].value
    assert "10.0.0.15" in datums[0].value


def test_los_datums_de_software_llevan_procedencia() -> None:
    events = parse_packages(
        '{"hits": {"hits": [{"_source": {"agent": {"id": "001"},'
        ' "package.action": "install", "package.name": "openssl"}}]}}'
    )
    datums = packages_to_datums(events)
    assert len(datums) == 1
    assert datums[0].key == "software"
    assert '"action":"install"' in datums[0].value
    assert '"name":"openssl"' in datums[0].value
