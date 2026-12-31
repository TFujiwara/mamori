"""Tests de la recepción de alertas.

Sin red: stub determinista del transporte (``_send``) para webhook e
index_alert, socket falso para la conversación SMTP y monkeypatch para el
entorno. Denegar por defecto: status no-2xx, destinatario vacío y método
desconocido son errores tipados — nunca un «entregado» en silencio.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import pytest

from mamori import notify as notify_mod
from mamori.adapters.opensearch import OpenSearchConfig, OpenSearchHttpError
from mamori.notify import (
    AlertDraft,
    EmailConfig,
    NotifyTransportError,
    NotifyUnknownMethodError,
    alert_body,
    alert_index_from_env,
    index_alert,
    index_config_from_env,
    notify,
    notify_config_from_env,
    smtp_data,
    smtp_deliver,
    smtp_ok,
    webhook_deliver,
)

_ENV_VARS = (
    "MAMORI_NOTIFY",
    "MAMORI_WEBHOOK_URL",
    "MAMORI_SMTP_HOST",
    "MAMORI_SMTP_PORT",
    "MAMORI_MAIL_FROM",
    "MAMORI_MAIL_TO",
    "MAMORI_INDEXER_URL",
    "MAMORI_INDEXER_API_KEY",
    "MAMORI_INDEXER_INDEX",
)


# ── Andamiaje ─────────────────────────────────────────────────────────────────


def _draft() -> AlertDraft:
    """Borrador de prueba (procedencia completa)."""
    return AlertDraft(
        title="mimikatz en prod-web-server",
        severity="critical",
        description="lsass accesado de forma anómala",
        agent_id="001",
        techniques=["T1003", "T1204"],
        source="watch",
    )


class _StubSend:
    """Stub determinista de la costura ``_send`` (espejo de Client.Stub):
    rutas (método, ruta exacta, status, cuerpo) y registro de peticiones."""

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
        self.requests.append(
            {"method": method, "url": url, "headers": dict(headers or {}), "body": body}
        )
        path = urlsplit(url).path
        for m, p, status, resp_body in self.routes:
            if m == method and p == path:
                return status, resp_body
        raise AssertionError(f"ruta no stubbeada: {method} {path}")


@pytest.fixture
def stub(monkeypatch: pytest.MonkeyPatch) -> _StubSend:
    s = _StubSend()
    monkeypatch.setattr(notify_mod, "_send", s)
    return s


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Entorno vacío de las variables de Mamori (default seguros)."""
    for var in _ENV_VARS:
        monkeypatch.delenv(var, raising=False)


# ── Cuerpo y bloque DATA ─────────────────────────────────────────────────────


def test_alert_body_lleva_la_procedencia_completa() -> None:
    body = alert_body(_draft())
    assert "[critical]" in body
    assert "mimikatz en prod-web-server" in body
    assert "Agente afectado: 001" in body
    assert "T1003" in body
    assert "Origen: watch" in body
    # Sin agente identificado: «desconocido» (nunca se inventa).
    anon = AlertDraft(
        title="t", severity="low", description="d", source="hunt"
    )
    assert "Agente afectado: desconocido" in alert_body(anon)


def test_smtp_data_arma_cabeceras_cuerpo_y_punto() -> None:
    cfg = EmailConfig(
        host="smtp.local",
        from_="mamori@localhost",
        to=["op@localhost", "soc@localhost"],
    )
    block = smtp_data(_draft(), cfg)
    assert "Subject: [Mamori] mimikatz en prod-web-server" in block
    assert "From: mamori@localhost" in block
    assert "To: op@localhost, soc@localhost" in block
    assert block.endswith("\r\n.")
    # Sin destinatario: denegar por defecto.
    empty = EmailConfig(host="smtp.local", from_="x@y", to=[])
    with pytest.raises(NotifyTransportError):
        smtp_data(_draft(), empty)


def test_smtp_ok_reconoce_el_codigo_por_prefijo() -> None:
    assert smtp_ok("220 smtp.local ESMTP", "220")
    # Respuesta multi-línea de EHLO: el primer tramo ya lleva el código.
    assert smtp_ok("250-mamori", "250")
    assert not smtp_ok("250 ok", "220")
    # Respuesta corta: no se puede verificar el código.
    assert not smtp_ok("22", "220")


# ── Webhook ───────────────────────────────────────────────────────────────────


def test_webhook_deliver_postea_y_deniega_status_no_2xx(stub: _StubSend) -> None:
    stub.route("POST", "/hooks/abc", 200, '{"ok":true}')
    webhook_deliver("https://hooks.local/hooks/abc", _draft())
    assert stub.requests[0]["url"] == "https://hooks.local/hooks/abc"
    body = stub.requests[0]["body"] or ""
    assert "mimikatz en prod-web-server" in body
    assert "critical" in body
    # status 500: Transport (nunca un «entregado» en silencio).
    stub.routes = []
    stub.route("POST", "/hooks/abc", 500, "boom")
    with pytest.raises(NotifyTransportError):
        webhook_deliver("https://hooks.local/hooks/abc", _draft())


# ── Configuración de recepción desde el entorno ─────────────────────────────


def test_notify_config_from_env_defaults_seguros(
    monkeypatch: pytest.MonkeyPatch, clean_env: None
) -> None:
    monkeypatch.setenv("MAMORI_NOTIFY", "webhook")
    monkeypatch.setenv("MAMORI_WEBHOOK_URL", "https://hooks.local/abc")
    monkeypatch.setenv("MAMORI_SMTP_HOST", "smtp.local")
    monkeypatch.setenv("MAMORI_SMTP_PORT", "587")
    monkeypatch.setenv("MAMORI_MAIL_FROM", "mamori@localhost")
    monkeypatch.setenv("MAMORI_MAIL_TO", "op@localhost,soc@localhost")
    cfg = notify_config_from_env()
    assert cfg.method == "webhook"
    assert cfg.webhook_url == "https://hooks.local/abc"
    assert cfg.smtp_host == "smtp.local"
    assert cfg.smtp_port == 587
    assert cfg.mail_from == "mamori@localhost"
    assert cfg.mail_to == ["op@localhost", "soc@localhost"]
    # Sin entorno: log por defecto (la alerta nunca se pierde en silencio).
    for var in _ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    cfg = notify_config_from_env()
    assert cfg.method == "log"
    assert cfg.smtp_port == 25
    assert cfg.mail_to == []
    # Puerto ilegible: fallback 25 (no se rompe la configuración).
    monkeypatch.setenv("MAMORI_SMTP_PORT", "abc")
    assert notify_config_from_env().smtp_port == 25


# ── index_alert (nivel 2 con puerta) ─────────────────────────────────────────


def test_index_alert_registra_la_alerta_en_el_indice(stub: _StubSend) -> None:
    stub.route("POST", "/mamori-alerts/_doc", 201, '{"result":"created"}')
    store = OpenSearchConfig(base="https://search.local:9200", api_key="KEY123")
    index_alert(store, "mamori-alerts", _draft())
    assert stub.requests[0]["url"] == "https://search.local:9200/mamori-alerts/_doc"
    assert stub.requests[0]["headers"]["Authorization"] == "ApiKey KEY123"
    body = stub.requests[0]["body"] or ""
    assert '"title":"mimikatz en prod-web-server"' in body
    assert '"severity":"critical"' in body
    # status no-2xx: OpenSearchHttpError (el borrador no se da por creado).
    stub.routes = []
    stub.route("POST", "/mamori-alerts/_doc", 500, "boom")
    with pytest.raises(OpenSearchHttpError):
        index_alert(OpenSearchConfig(base="https://search.local:9200"), "mamori-alerts", _draft())


def test_index_config_from_env_none_sin_url(
    monkeypatch: pytest.MonkeyPatch, clean_env: None
) -> None:
    # Denegar por defecto: sin MAMORI_INDEXER_URL no hay escritura al SIEM
    # (None); el índice default es mamori-alertas.
    assert index_config_from_env() is None
    assert alert_index_from_env() == "mamori-alertas"
    monkeypatch.setenv("MAMORI_INDEXER_URL", "http://opensearch.local:9200")
    monkeypatch.setenv("MAMORI_INDEXER_API_KEY", "clave")
    monkeypatch.setenv("MAMORI_INDEXER_INDEX", "alertas-casa")
    cfg = index_config_from_env()
    assert cfg is not None
    assert cfg.base == "http://opensearch.local:9200"
    assert cfg.api_key == "clave"
    assert alert_index_from_env() == "alertas-casa"


# ── Conversación SMTP (socket falso) ────────────────────────────────────────


class _FakeSMTP:
    """Socket SMTP falso: graba lo enviado y responde con códigos en
    cola."""

    def __init__(self, replies: list[bytes]) -> None:
        self.sent: list[bytes] = []
        self._replies = replies
        self.closed = False

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def recv(self, _n: int) -> bytes:
        return self._replies.pop(0) if self._replies else b""

    def close(self) -> None:
        self.closed = True


def test_smtp_deliver_conversacion_completa(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeSMTP(
        [
            b"220 smtp.local ESMTP",
            b"250-mamori",  # EHLO
            b"250 ok",  # MAIL FROM
            b"250 ok",  # RCPT TO (op)
            b"250 ok",  # RCPT TO (soc)
            b"354 go ahead",  # DATA
            b"250 ok",  # bloque enviado
        ]
    )
    monkeypatch.setattr(notify_mod, "_smtp_connect", lambda host, port: fake)
    cfg = EmailConfig(host="smtp.local", from_="mamori@localhost", to=["op@localhost", "soc@localhost"])
    smtp_deliver(cfg, _draft())
    lines = [chunk.decode("utf-8") for chunk in fake.sent]
    assert lines[0] == "EHLO mamori\r\n"
    assert lines[1] == "MAIL FROM:<mamori@localhost>\r\n"
    assert lines[2] == "RCPT TO:<op@localhost>\r\n"
    assert lines[3] == "RCPT TO:<soc@localhost>\r\n"
    assert lines[4] == "DATA\r\n"
    assert lines[5].startswith("Subject: [Mamori] mimikatz en prod-web-server\r\n")
    assert lines[5].endswith("\r\n.\r\n")
    assert lines[6] == "QUIT\r\n"
    assert fake.closed  # el socket se cierra en cualquier salida


# ── Despacho por método (Notifier.Auto) ─────────────────────────────────────


def test_notify_auto_despacha_log_y_deniega_metodo_desconocido(
    monkeypatch: pytest.MonkeyPatch, clean_env: None, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_log = notify_mod.NotifyConfig(
        method="log",
        webhook_url="",
        smtp_host="",
        smtp_port=25,
        mail_from="",
        mail_to=[],
    )
    notify(cfg_log, _draft())
    captured = capsys.readouterr()
    assert "[critical] mimikatz en prod-web-server" in captured.out
    # Método desconocido: UnknownMethod (nunca un «entregado» en silencio).
    cfg_bogus = notify_mod.NotifyConfig(
        method="bogus",
        webhook_url="",
        smtp_host="",
        smtp_port=25,
        mail_from="",
        mail_to=[],
    )
    with pytest.raises(NotifyUnknownMethodError):
        notify(cfg_bogus, _draft())
