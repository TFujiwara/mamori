"""Tests de las escrituras de inventario Wazuh (alta/baja de sondas).

Sin red: stub determinista que sustituye la costura ``_send`` (espejo de
``http.Client.Stub`` de Blood): enruta por método+ruta y registra peticiones.
Cubre: register_probe (POST /agents — la clave del manager nunca sale), ip
default "any" explícito y unregister_probe (resolución por nombre + DELETE).
Las escrituras se despachan por la capa unificada ``WazuhManagerAdapter``
(espejo de Blood: la capa WazuhInventory quedó sustituida por WazuhManager);
la contención vía active-response se prueba en ``test_wazuh_manager``.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import pytest

from mamori.adapters.wazuh import WazuhConfig, WazuhWriteDeniedError
from mamori.adapters.wazuh import client as wazuh_client
from mamori.adapters.wazuh.manager import ActiveResponseConfig, WazuhManagerAdapter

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


# ── Escrituras de inventario (sondas vía capa unificada) ─────────────────────


def test_register_probe_crea_la_sonda_y_la_clave_nunca_sale(stub: _StubSend) -> None:
    stub.route("POST", "/security/user/auth", 200, '{"data": {"token": "TOKEN123"}}')
    stub.route("POST", "/agents", 200, '{"data": {"id": "007", "key": "SECRETA-NO-LOGUEAR"}}')
    adapter = WazuhManagerAdapter(_cfg(), _ar_cfg(), "register_probe")
    result = adapter.execute("sonda-01", {"name": "sonda-01", "ip": "10.0.0.99"})
    assert result == {"id": "007", "outcome": "registered"}
    # La clave que el manager devolvió es un secreto: no aparece en el
    # resultado (solo id + outcome).
    blob = json.dumps(result)
    assert "SECRETA-NO-LOGUEAR" not in blob
    assert "key" not in result
    # El cuerpo enviado lleva name + ip explícita.
    assert len(stub.requests) == 2
    assert stub.requests[0]["url"] == "https://wazuh.local:55000/security/user/auth"
    assert stub.requests[1]["url"] == "https://wazuh.local:55000/agents"
    assert stub.requests[1]["json"] == {"name": "sonda-01", "ip": "10.0.0.99"}
    # Bearer en la escritura (token del authenticate).
    assert stub.requests[1]["headers"]["Authorization"] == "Bearer TOKEN123"


def test_register_probe_sin_ip_envia_any_explicito(stub: _StubSend) -> None:
    stub.route("POST", "/security/user/auth", 200, '{"data": {"token": "T"}}')
    stub.route("POST", "/agents", 200, '{"data": {"id": "008"}}')
    adapter = WazuhManagerAdapter(_cfg(), _ar_cfg(), "register_probe")
    result = adapter.execute("sonda-02", {"name": "sonda-02"})
    assert result == {"id": "008", "outcome": "registered"}
    # Sin ip se envía "any" explícito (default documentado de Wazuh).
    assert stub.requests[1]["json"]["ip"] == "any"


def test_unregister_probe_resuelve_el_id_por_nombre_y_hace_delete(stub: _StubSend) -> None:
    stub.route("POST", "/security/user/auth", 200, '{"data": {"token": "T"}}')
    stub.route("GET", "/agents/name/sonda-01", 200, '{"data": {"id": "007"}}')
    stub.route("DELETE", "/agents/007", 200, "{}")
    adapter = WazuhManagerAdapter(_cfg(), _ar_cfg(), "unregister_probe")
    result = adapter.execute("sonda-01", {"name": "sonda-01"})
    assert result == {"id": "007", "outcome": "removed"}
    assert len(stub.requests) == 3
    assert stub.requests[2]["url"] == "https://wazuh.local:55000/agents/007"


def test_la_simetria_mutua_del_registro_se_cumple_en_la_capa_reverse(stub: _StubSend) -> None:
    stub.route("POST", "/security/user/auth", 200, '{"data": {"token": "T"}}')
    stub.route("POST", "/agents", 200, '{"data": {"id": "009"}}')
    adapter = WazuhManagerAdapter(_cfg(), _ar_cfg(), "unregister_probe")
    # reverse de unregister_probe = registrar de nuevo.
    result = adapter.reverse("sonda-03", {"name": "sonda-03", "ip": "10.0.0.77"})
    assert result == {"id": "009", "outcome": "registered"}
    assert len(stub.requests) == 2
    assert stub.requests[1]["url"] == "https://wazuh.local:55000/agents"


def test_sin_host_configurado_la_capa_deniega_la_escritura(stub: _StubSend) -> None:
    cfg = WazuhConfig(host="")
    adapter = WazuhManagerAdapter(cfg, _ar_cfg(), "register_probe")
    with pytest.raises(WazuhWriteDeniedError, match="MAMORI_WAZUH_HOST"):
        adapter.execute("sonda-04", {"name": "sonda-04"})
    # Sin red: ni autenticación ni escritura.
    assert stub.requests == []
