"""Tests del adaptador Wazuh (puerto tipado de ``WazuhAdapter`` en cliente.py).

Sin red: stub determinista que sustituye la costura ``_send`` (espejo de
``http.Client.Stub`` de Blood): enruta por método+ruta y registra peticiones.
Cubre el contrato que el puerto hereda del original Python: autenticación con
credenciales JSON y token en data.token, GET con Authorization Bearer y
params, get_alert sobre alerts/<id>, get_agents sobre data.affected_items,
denegación de escritura y errores tipados de status/cuerpo.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import pytest

from mamori.adapters.wazuh import (
    WazuhBadResponseError,
    WazuhConfig,
    WazuhHttpError,
    WazuhWriteDeniedError,
    authenticate,
    get_agents,
    get_alert,
    read,
    wazuh_config_from_env,
    write,
)
from mamori.adapters.wazuh import client as wazuh_client

# ── Andamiaje ─────────────────────────────────────────────────────────────────


def _cfg() -> WazuhConfig:
    """Config de prueba (usuario/contraseña propios, puerto por defecto)."""
    return WazuhConfig(host="wazuh.local", user="analyst", password="s3cret")


class _StubSend:
    """Stub determinista de la costura ``_send`` (espejo de Client.Stub):
    rutas (método, ruta exacta, status, cuerpo) y registro de peticiones."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.routes: list[tuple[str, str, int, bytes]] = []

    def route(self, method: str, path: str, status: int, body: str | bytes) -> None:
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        self.routes.append((method, path, status, raw))

    def __call__(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        verify_ssl: bool = True,
    ) -> tuple[int, bytes]:
        self.requests.append(
            {"method": method, "url": url, "headers": dict(headers or {}), "json": json_body}
        )
        path = urlsplit(url).path
        for m, p, status, body in self.routes:
            if m == method and p == path:
                return status, body
        raise AssertionError(f"ruta no stubbeada: {method} {path}")


@pytest.fixture
def stub(monkeypatch: pytest.MonkeyPatch) -> _StubSend:
    s = _StubSend()
    monkeypatch.setattr(wazuh_client, "_send", s)
    return s


# ── Autenticación y lecturas base ─────────────────────────────────────────────


def test_authenticate_hace_post_con_credenciales(stub: _StubSend) -> None:
    stub.route("POST", "/security/user/auth", 200, '{"data": {"token": "TOKEN123"}}')
    token = authenticate(_cfg())
    assert token == "TOKEN123"
    assert len(stub.requests) == 1
    assert stub.requests[0]["url"] == "https://wazuh.local:55000/security/user/auth"
    # El cuerpo lleva las credenciales JSON (fiel al json= de httpx).
    assert stub.requests[0]["json"] == {"username": "analyst", "password": "s3cret"}


def test_read_hace_get_con_bearer_y_params(stub: _StubSend) -> None:
    stub.route("GET", "/alerts/001", 200, '{"id": "001"}')
    out = read(_cfg(), "TOKEN123", "alerts/001", [("size", "5")])
    assert out == '{"id": "001"}'
    assert stub.requests[0]["headers"]["Authorization"] == "Bearer TOKEN123"
    assert stub.requests[0]["url"] == "https://wazuh.local:55000/alerts/001?size=5"


def test_get_alert_consulta_alerts_id(stub: _StubSend) -> None:
    stub.route("GET", "/alerts/002", 200, '{"id": "002"}')
    assert get_alert(_cfg(), "T", "002") == '{"id": "002"}'
    assert stub.requests[0]["url"] == "https://wazuh.local:55000/alerts/002"


def test_config_defaults_del_original() -> None:
    cfg = WazuhConfig(host="wazuh.local")
    assert cfg.user == "mamori"
    assert cfg.password == ""
    assert cfg.port == 55_000


def test_status_no_2xx_es_http_error(stub: _StubSend) -> None:
    stub.route("POST", "/security/user/auth", 401, "unauthorized")
    with pytest.raises(WazuhHttpError) as exc_info:
        authenticate(_cfg())
    assert exc_info.value.status == 401


def test_respuesta_auth_ilegible_es_bad_response(stub: _StubSend) -> None:
    stub.route("POST", "/security/user/auth", 200, "no-es-json")
    with pytest.raises(WazuhBadResponseError):
        authenticate(_cfg())


def test_escritura_denegada_por_defecto() -> None:
    with pytest.raises(WazuhWriteDeniedError):
        write()


def test_token_vacio_es_bad_response(stub: _StubSend) -> None:
    # El original devolvía "" y el siguiente GET fallaba con 401; aquí se
    # deniega en la frontera (nunca un token vacío como si fuera válido).
    stub.route("POST", "/security/user/auth", 200, '{"data": {"token": ""}}')
    with pytest.raises(WazuhBadResponseError):
        authenticate(_cfg())


def test_respuesta_sin_token_es_bad_response(stub: _StubSend) -> None:
    # El original moría con KeyError; aquí es error tipado.
    stub.route("POST", "/security/user/auth", 200, '{"data": {}}')
    with pytest.raises(WazuhBadResponseError):
        authenticate(_cfg())


def test_respuesta_sin_data_es_bad_response(stub: _StubSend) -> None:
    stub.route("POST", "/security/user/auth", 200, '{"token": "x"}')
    with pytest.raises(WazuhBadResponseError):
        authenticate(_cfg())


def test_cuerpo_no_utf8_es_bad_response(stub: _StubSend) -> None:
    stub.route("POST", "/security/user/auth", 200, b"\xff\xfe\x00")
    with pytest.raises(WazuhBadResponseError):
        authenticate(_cfg())


# ── Assets afectados (GET /agents) ────────────────────────────────────────────


_AGENTS_WIRE = (
    '{"data": {"affected_items": [{"id": "001", "name": "prod-web-server",'
    ' "status": "active", "version": "Wazuh v4.7.2", "user": "admin",'
    ' "ip": "10.0.0.15", "mac": "52:54:00:12:34:56",'
    ' "os": {"name": "Ubuntu", "version": "22.04"},'
    ' "dateAddLastKeepAlive": "2024-06-01 10:00:00", "mergedSum": "abc123"}],'
    ' "total_affected_items": 1}, "error": 0}'
)


def test_get_agents_lee_los_assets_con_la_identidad_reportada(stub: _StubSend) -> None:
    stub.route("GET", "/agents", 200, _AGENTS_WIRE)
    agents = get_agents(_cfg(), "TOKEN123", 50)
    assert len(agents) == 1
    agent = agents[0]
    assert agent.id == "001"
    assert agent.name == "prod-web-server"
    assert agent.status == "active"
    assert agent.user == "admin"
    assert agent.ip == "10.0.0.15"
    assert agent.mac == "52:54:00:12:34:56"
    assert agent.os_name == "Ubuntu"
    assert agent.os_version == "22.04"
    assert agent.version == "Wazuh v4.7.2"
    assert agent.last_keepalive == "2024-06-01 10:00:00"
    # La query lleva el límite; los campos extra del wire se ignoran.
    assert stub.requests[0]["url"] == "https://wazuh.local:55000/agents?limit=50"


def test_get_agents_descarta_lo_que_no_identifica_y_asume_none(stub: _StubSend) -> None:
    stub.route(
        "GET",
        "/agents",
        200,
        '{"data": {"affected_items": ['
        '{"name": "sin-id"}, {"id": "002"},'
        ' {"id": "003", "name": "db-01", "status": "disconnected"},'
        ' {"id": 7, "name": "num-id", "status": "active"}'
        '], "total_affected_items": 4}, "error": 0}',
    )
    agents = get_agents(_cfg(), "T", 10)
    # Sin id o sin name: el asset no se identifica y se descarta.
    assert len(agents) == 2
    assert agents[0].id == "003"
    assert agents[0].user is None
    assert agents[0].ip is None
    assert agents[0].mac is None
    assert agents[0].os_name is None
    # El id numérico se formatea como cadena (nunca se inventa nada).
    assert agents[1].id == "7"


def test_get_agents_lista_vacia_devuelve_cero(stub: _StubSend) -> None:
    stub.route("GET", "/agents", 200, '{"data": {"affected_items": []}, "error": 0}')
    assert get_agents(_cfg(), "T", 10) == []


def test_get_agents_json_ilegible_es_bad_response(stub: _StubSend) -> None:
    stub.route("GET", "/agents", 200, "esto-no-es-json")
    with pytest.raises(WazuhBadResponseError):
        get_agents(_cfg(), "T", 10)


def test_get_agents_sin_data_es_bad_response(stub: _StubSend) -> None:
    # El manager siempre devuelve data.affected_items: su ausencia es un
    # contrato roto, no una lista vacía (denegar por defecto).
    stub.route("GET", "/agents", 200, '{"error": 0}')
    with pytest.raises(WazuhBadResponseError):
        get_agents(_cfg(), "T", 10)


# ── Configuración desde el entorno ────────────────────────────────────────────


def test_config_from_env_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("MAMORI_WAZUH_HOST", "MAMORI_WAZUH_PORT", "MAMORI_WAZUH_USER", "MAMORI_WAZUH_PASSWORD"):
        monkeypatch.delenv(var, raising=False)
    cfg = wazuh_config_from_env()
    assert cfg.host == ""
    assert cfg.port == 55_000
    assert cfg.user == "mamori"
    assert cfg.password == ""


def test_config_from_env_puerto_ilegible_es_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MAMORI_WAZUH_HOST", "wazuh.local")
    monkeypatch.setenv("MAMORI_WAZUH_PORT", "abc")
    monkeypatch.setenv("MAMORI_WAZUH_USER", "")
    cfg = wazuh_config_from_env()
    # Puerto ilegible → default documentado (no se adivina otro).
    assert cfg.port == 55_000
    assert cfg.user == "mamori"
    monkeypatch.setenv("MAMORI_WAZUH_PORT", "55001")
    assert wazuh_config_from_env().port == 55_001
