"""Tests de la contención vía active-response y de la capa unificada
``WazuhManagerAdapter`` (espejo de ``d9283b2`` de Blood).

Sin red: stub determinista que sustituye la costura ``_send`` (espejo de
``http.Client.Stub`` de Blood). Cubre: despacho isolate/block/disable sobre
PUT /active-response (forma del wire + resultado honesto "dispatched"),
agente ausente en params (no se adivina), inversa sin comando configurado
(el API no revierte scripts stock), host sin configurar, la denegación de
yara/Tipos fuera de registro y el despacho de honeypots (comando AR custom
del manager, nombre en params, denegación tipada sin comando).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import pytest

from mamori.adapters.wazuh import WazuhConfig, WazuhWriteDeniedError
from mamori.adapters.wazuh import client as wazuh_client
from mamori.adapters.wazuh.manager import (
    ActiveResponseConfig,
    WazuhManagerAdapter,
    build_wazuh_manager_registry,
)

# ── Andamiaje ─────────────────────────────────────────────────────────────────


def _cfg() -> WazuhConfig:
    """Config de prueba (usuario/contraseña propios, puerto por defecto)."""
    return WazuhConfig(host="wazuh.local", user="analyst", password="s3cret")


def _ar_cfg() -> ActiveResponseConfig:
    """Config de active-response de prueba: forward con defaults stock,
    inversas y honeypots sin configurar (el API no revierte scripts stock y
    el comando de honeypot lo define el manager → denegación tipada)."""
    return ActiveResponseConfig(
        isolate="host-isolation",
        unisolate="",
        block="firewall-drop",
        unblock="",
        disable_account="disable-account",
        enable_account="",
        honeypot_deploy="",
        honeypot_retire="",
    )


def _ar_cfg_honeypot() -> ActiveResponseConfig:
    """Config de active-response con los comandos AR de honeypots del manager
    configurados (comandos custom; las variantes Windows y Linux las define el
    manager — el wire es idéntico)."""
    return ActiveResponseConfig(
        isolate="host-isolation",
        unisolate="",
        block="firewall-drop",
        unblock="",
        disable_account="disable-account",
        enable_account="",
        honeypot_deploy="honeypot-deploy",
        honeypot_retire="honeypot-retire",
    )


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


# ── Contención vía active-response (capa unificada WazuhManager) ──────────────


def test_isolate_host_despacha_active_response_sobre_el_agente(stub: _StubSend) -> None:
    stub.route("POST", "/security/user/auth", 200, '{"data": {"token": "TOKEN123"}}')
    stub.route(
        "PUT", "/active-response", 200, '{"message": "Command dispatched", "error": 0}'
    )
    adapter = WazuhManagerAdapter(_cfg(), _ar_cfg(), "isolate_host")
    result = adapter.execute("007", {})
    # Resultado honesto: solo lo que reportó el manager (no se afirma la
    # ejecución en el agente).
    assert result == {
        "command": "host-isolation",
        "agent": "007",
        "outcome": "dispatched",
        "message": "Command dispatched",
    }
    # Forma de la request: PUT /active-response con command + agents_list +
    # arguments + custom (formato del cliente de referencia).
    assert len(stub.requests) == 2
    assert stub.requests[1]["url"] == "https://wazuh.local:55000/active-response"
    assert stub.requests[1]["json"] == {
        "command": "host-isolation",
        "agents_list": ["007"],
        "arguments": [],
        "custom": True,
    }
    # Bearer en la escritura (token del authenticate).
    assert stub.requests[1]["headers"]["Authorization"] == "Bearer TOKEN123"


def test_block_indicator_despacha_firewall_drop_con_la_ip_y_el_agente(
    stub: _StubSend,
) -> None:
    stub.route("POST", "/security/user/auth", 200, '{"data": {"token": "T"}}')
    stub.route(
        "PUT", "/active-response", 200, '{"message": "ok", "error": 0}'
    )
    adapter = WazuhManagerAdapter(_cfg(), _ar_cfg(), "block_indicator")
    result = adapter.execute("203.0.113.45", {"agent": "003"})
    assert result["command"] == "firewall-drop"
    assert result["agent"] == "003"
    assert result["outcome"] == "dispatched"
    # La IP viaja en arguments; el agente sale de params.
    assert stub.requests[1]["json"] == {
        "command": "firewall-drop",
        "agents_list": ["003"],
        "arguments": ["203.0.113.45"],
        "custom": True,
    }


def test_disable_account_despacha_disable_account_con_el_usuario_y_el_agente(
    stub: _StubSend,
) -> None:
    stub.route("POST", "/security/user/auth", 200, '{"data": {"token": "T"}}')
    stub.route("PUT", "/active-response", 200, '{"message": "ok", "error": 0}')
    adapter = WazuhManagerAdapter(_cfg(), _ar_cfg(), "disable_account")
    result = adapter.execute("ana", {"agent": "003"})
    assert result["command"] == "disable-account"
    assert result["agent"] == "003"
    # El usuario deshabilitado viaja en arguments.
    assert stub.requests[1]["json"]["arguments"] == ["ana"]


def test_block_indicator_sin_agente_en_params_se_niega(stub: _StubSend) -> None:
    # El AR corre sobre agentes: sin agent en params no se despacha (denegar
    # por defecto, nunca adivinar sobre qué agente bloquear).
    adapter = WazuhManagerAdapter(_cfg(), _ar_cfg(), "block_indicator")
    with pytest.raises(WazuhWriteDeniedError, match="agente objetivo"):
        adapter.execute("203.0.113.45", {})
    # Sin red: no se autentica ni se despacha.
    assert stub.requests == []


def test_la_inversa_sin_comando_configurado_se_niega_tipada(stub: _StubSend) -> None:
    # reverse de block_indicator = unblock (sin configurar → denegación
    # tipada): el API de Wazuh no revierte los scripts stock.
    adapter = WazuhManagerAdapter(_cfg(), _ar_cfg(), "block_indicator")
    with pytest.raises(WazuhWriteDeniedError, match="no está configurado"):
        adapter.reverse("203.0.113.45", {"agent": "003"})
    assert stub.requests == []


def test_sin_host_configurado_la_contencion_se_niega(stub: _StubSend) -> None:
    cfg = WazuhConfig(host="")
    adapter = WazuhManagerAdapter(cfg, _ar_cfg(), "isolate_host")
    with pytest.raises(WazuhWriteDeniedError, match="MAMORI_WAZUH_HOST"):
        adapter.execute("007", {})
    assert stub.requests == []


def test_yara_y_tipos_desconocidos_se_niegan() -> None:
    # yara no tiene endpoint de active-response en Wazuh (requiere un
    # backend YARA aparte): se niega, no se intenta despachar (espejo del
    # NoAdapter de Blood — en Python la capa rechaza la construcción).
    with pytest.raises(ValueError, match="active-response"):
        WazuhManagerAdapter(_cfg(), _ar_cfg(), "yara_scan")
    with pytest.raises(ValueError, match="active-response"):
        WazuhManagerAdapter(_cfg(), _ar_cfg(), "yara_scan_cancel")
    # Fuera de las cuatro tablas (contención, inventario, externo y
    # honeypots): denegar por defecto.
    with pytest.raises(ValueError, match="no registrado"):
        WazuhManagerAdapter(_cfg(), _ar_cfg(), "delete_everything")


# ── Honeypots vía active-response (comando AR custom del manager) ────────────


def test_honeypot_deploy_despacha_active_response_con_el_comando_del_manager(
    stub: _StubSend,
) -> None:
    stub.route("POST", "/security/user/auth", 200, '{"data": {"token": "TOKEN123"}}')
    stub.route(
        "PUT", "/active-response", 200, '{"message": "Command dispatched", "error": 0}'
    )
    adapter = WazuhManagerAdapter(_cfg(), _ar_cfg_honeypot(), "honeypot_deploy")
    result = adapter.execute("007", {"name": "canary-share-01"})
    # Resultado honesto: solo lo que reportó el manager (la ejecución en el
    # endpoint la registra el agente en active-responses.log).
    assert result == {
        "command": "honeypot-deploy",
        "agent": "007",
        "outcome": "dispatched",
        "message": "Command dispatched",
        "honeypot": "canary-share-01",
    }
    # Forma del wire (idéntica a la contención — el comando lo define el
    # manager, con variantes Windows y Linux): command + agents_list +
    # arguments (el nombre del honeypot viaja en primero) + custom.
    assert len(stub.requests) == 2
    assert stub.requests[1]["url"] == "https://wazuh.local:55000/active-response"
    assert stub.requests[1]["json"] == {
        "command": "honeypot-deploy",
        "agents_list": ["007"],
        "arguments": ["canary-share-01"],
        "custom": True,
    }
    assert stub.requests[1]["headers"]["Authorization"] == "Bearer TOKEN123"


def test_honeypot_retire_despacha_el_comando_inverso(stub: _StubSend) -> None:
    stub.route("POST", "/security/user/auth", 200, '{"data": {"token": "T"}}')
    stub.route("PUT", "/active-response", 200, '{"message": "ok", "error": 0}')
    # La inversa sale del registro unificado (simetría mutua): el reverse de
    # un adaptador de honeypot_deploy despacha honeypot_retire.
    adapter = WazuhManagerAdapter(_cfg(), _ar_cfg_honeypot(), "honeypot_deploy")
    result = adapter.reverse("007", {"name": "canary-share-01"})
    assert result["command"] == "honeypot-retire"
    assert result["outcome"] == "dispatched"
    assert stub.requests[1]["json"]["command"] == "honeypot-retire"
    # El tipo propio también despacha (propuesta directa de honeypot_retire).
    retire = WazuhManagerAdapter(_cfg(), _ar_cfg_honeypot(), "honeypot_retire")
    assert retire.execute("007", {"name": "canary-share-01"})["command"] == (
        "honeypot-retire"
    )


def test_honeypot_sin_comando_configurado_se_niega_tipada(stub: _StubSend) -> None:
    # Sin comando AR configurado (MAMORI_AR_HONEYPOT_*): denegación tipada —
    # no hay script stock de honeypot en Wazuh, el manager lo define.
    adapter = WazuhManagerAdapter(_cfg(), _ar_cfg(), "honeypot_deploy")
    with pytest.raises(WazuhWriteDeniedError, match="no está configurado"):
        adapter.execute("007", {"name": "canary-share-01"})
    assert stub.requests == []


def test_honeypot_sin_nombre_en_params_se_niega(stub: _StubSend) -> None:
    # El nombre viaja como argumento AR: sin él no se adivina (denegar por
    # defecto).
    adapter = WazuhManagerAdapter(_cfg(), _ar_cfg_honeypot(), "honeypot_deploy")
    with pytest.raises(WazuhWriteDeniedError, match="nombre del honeypot"):
        adapter.execute("007", {})
    with pytest.raises(WazuhWriteDeniedError, match="nombre del honeypot"):
        adapter.execute("007", {"name": ""})
    assert stub.requests == []


def test_honeypot_sin_host_configurado_se_niega(stub: _StubSend) -> None:
    cfg = WazuhConfig(host="")
    adapter = WazuhManagerAdapter(cfg, _ar_cfg_honeypot(), "honeypot_deploy")
    with pytest.raises(WazuhWriteDeniedError, match="MAMORI_WAZUH_HOST"):
        adapter.execute("007", {"name": "canary-share-01"})
    assert stub.requests == []


def test_los_honeypots_son_despachables_y_reversibles() -> None:
    # La capa unificada monta los dos tipos (registro de honeypots) y ambos
    # son reversibles con simetría mutua (desplegar ↔ retirar).
    assert WazuhManagerAdapter(_cfg(), _ar_cfg_honeypot(), "honeypot_deploy").reversible
    assert WazuhManagerAdapter(_cfg(), _ar_cfg_honeypot(), "honeypot_retire").reversible
    registry = build_wazuh_manager_registry(_cfg(), _ar_cfg_honeypot())
    assert "honeypot_deploy" in registry
    assert "honeypot_retire" in registry
    assert len(registry) == 10
