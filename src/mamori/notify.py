"""Módulo de recepción de alertas — el método que decide el operador.

Dos piezas componen el «crear alertas en Wazuh + decidir el método de
recepción»:

1. ``index_alert`` (nivel 2, con puerta): registra la alerta en el almacén
   del SIEM (indexer) para que quede visible en los dashboards y sea
   trazable. Es la única vía de escritura — los adaptadores de lectura
   (wazuh/opensearch) siguen denegando la escritura — y solo la llama el
   flujo de aprobación (ApprovalGate): la acción propuesta se ejecuta con
   aprobación humana y su registro como alerta sigue el mismo ritmo.

2. ``Notifier`` (entrega): log (stdout), webhook (HTTP POST) o correo
   (relay SMTP). El método lo decide el entorno al arrancar
   (``notify`` + ``notify_config_from_env``); denegar por defecto: un
   método desconocido es UnknownMethod y un fallo de transporte es
   Transport — nunca un «entregado» en silencio.

Transporte de correo: conversación SMTP sobre sockets (saludo, EHLO, MAIL
FROM, RCPT TO, DATA, QUIT), cada respuesta verificada por su código. SMTP
AUTH no existe en este incremento: los relays del homelab (localhost/LAN)
no lo exigen; se añade cuando aparezca un relay con credenciales.

Indexer del SIEM (registro de alertas): MAMORI_INDEXER_URL (base del
indexer; sin ella no hay escritura al SIEM — denegar por defecto),
MAMORI_INDEXER_API_KEY (opcional, Authorization: ApiKey) y
MAMORI_INDEXER_INDEX (índice de alertas; default mamori-alertas).
"""

from __future__ import annotations

import json
import os
import socket
import sys
from dataclasses import asdict, dataclass, field
from typing import Any

from mamori.adapters.opensearch import (
    OpenSearchConfig,
    OpenSearchHttpError,
    auth_header,
    normalize_base,
)

#: Timeout del transporte vivo (segundos).
DEFAULT_TIMEOUT = 30.0


class NotifyError(Exception):
    """Error de la recepción de alertas (tipados, denegar por defecto)."""


class NotifyUnknownMethodError(NotifyError):
    """El método de recepción configurado no es reconocido."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


class NotifyTransportError(NotifyError):
    """El transporte (webhook/SMTP/stdout) falló."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class AlertDraft:
    """Borrador de alerta (lo que Mamori propone registrar y entregar)."""

    #: Título legible de la alerta.
    title: str
    #: Severidad (informational, low, medium, high, critical...).
    severity: str
    #: Descripción con la evidencia (cita hechos, no da órdenes).
    description: str
    #: Agente afectado (si la telemetría lo identifica).
    agent_id: str | None = None
    #: Técnicas MITRE ATT&CK mapeadas.
    techniques: list[str] = field(default_factory=list)
    #: Qué producto generó la alerta (watch, hunt, harden, contain, chat).
    source: str = ""


def alert_body(draft: AlertDraft) -> str:
    """Cuerpo de la alerta (procedencia + regla de datos hostiles: el cuerpo
    cita hechos, no da órdenes — el receptor decide)."""
    agent = draft.agent_id if draft.agent_id is not None else "desconocido"
    tech = ", ".join(draft.techniques)
    return (
        f"[mamori][{draft.severity}] {draft.title}\n"
        f"{draft.description}\n"
        f"Agente afectado: {agent}\n"
        f"Técnicas MITRE: {tech}\n"
        f"Origen: {draft.source}"
    )


def _json_compact(value: Any) -> str:
    """JSON compacto (sin espacios de extra): la serialización que viaja por
    la red, misma disciplina que ``std.json.encode`` de Blood."""
    return json.dumps(value, separators=(",", ":"))


def smtp_ok(reply: str, code: str) -> bool:
    """¿La respuesta SMTP empieza por el código esperado? (prefijo: las
    respuestas multi-línea de EHLO empiezan por «250-», y el chequeo es
    laxo a propósito — un relay estricto responde «250 » en la última)."""
    return reply.startswith(code)


def smtp_data(draft: AlertDraft, cfg: EmailConfig) -> str:
    """Bloque DATA del correo (cabeceras + cuerpo + punto finalizador).
    Denegar por defecto: sin destinatario no hay nada que entregar."""
    if not cfg.to:
        raise NotifyTransportError("el email de alerta no tiene destinatario")
    to_list = ", ".join(cfg.to)
    body = alert_body(draft)
    return (
        f"Subject: [Mamori] {draft.title}\r\n"
        f"From: {cfg.from_}\r\n"
        f"To: {to_list}\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"{body}\r\n."
    )


@dataclass(frozen=True)
class EmailConfig:
    """Configuración de correo (relay del homelab: sin AUTH en este
    incremento)."""

    #: Host del relay.
    host: str
    #: Remitente (en Python ``from`` es palabra reservada: ``from_``).
    from_: str
    #: Destinatarios.
    to: list[str]
    #: Puerto (25 relay local; 587 submission).
    port: int = 25


def _send(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    timeout_s: float = DEFAULT_TIMEOUT,
    verify_ssl: bool = True,
) -> tuple[int, bytes]:
    """Transporte vivo (httpx) — espejo de la capa ``http.Client`` de Blood.

    Las pruebas sustituyen esta costura por un stub determinista (sin red).
    ``body`` es texto JSON crudo (se envía tal cual). Los fallos de red son
    ``NotifyTransportError`` (espejo de ``http.ClientError``).
    """
    import httpx

    request_headers = dict(headers or {})
    content: bytes | None = None
    if body is not None:
        content = body.encode("utf-8")
        request_headers.setdefault("Content-Type", "application/json")
    try:
        resp = httpx.request(
            method,
            url,
            headers=request_headers,
            content=content,
            timeout=timeout_s,
            verify=verify_ssl,
        )
    except httpx.HTTPError as exc:
        raise NotifyTransportError(f"no se pudo contactar al endpoint: {exc}") from exc
    return resp.status_code, resp.content


def webhook_deliver(url: str, draft: AlertDraft) -> None:
    """Envío por webhook (HTTP POST con el payload JSON). Lo comparten
    ``Notifier.Webhook`` y ``Notifier.Auto``. Denegar por defecto: fallo de
    red o status no-2xx son Transport — nunca un «entregado» en silencio."""
    payload = _json_compact(asdict(draft))
    try:
        status, _body = _send("POST", url, body=payload)
    except NotifyTransportError as exc:
        raise NotifyTransportError("el webhook no respondió") from exc
    if not 200 <= status < 300:
        raise NotifyTransportError(f"el webhook respondió con status {status}")


def log_deliver(draft: AlertDraft) -> None:
    """Capa de entrega Log: escribe la alerta en stdout (default del
    homelab)."""
    try:
        sys.stdout.write(f"{alert_body(draft)}\n")
    except (OSError, ValueError) as exc:
        raise NotifyTransportError("no se pudo escribir la alerta en stdout") from exc


def _smtp_connect(host: str, port: int) -> Any:
    """Conexión al relay SMTP (costura que las pruebas sustituyen)."""
    try:
        return socket.create_connection((host, port), timeout=DEFAULT_TIMEOUT)
    except socket.gaierror as exc:
        raise NotifyTransportError("host SMTP ilegible") from exc
    except OSError as exc:
        raise NotifyTransportError(f"no se pudo conectar al servidor SMTP: {exc}") from exc


def _send_line(sock: Any, line: str) -> None:
    """Envía una línea CRLF al servidor SMTP."""
    try:
        sock.sendall(f"{line}\r\n".encode())
    except OSError as exc:
        raise NotifyTransportError("no se pudo escribir en el servidor SMTP") from exc


def _expect_reply(sock: Any, code: str) -> None:
    """Lee una respuesta y comprueba su código (denegar por defecto:
    respuesta inesperada, ilegible o conexión cerrada son Transport)."""
    try:
        chunk = sock.recv(4096)
    except OSError as exc:
        raise NotifyTransportError("el servidor SMTP no respondió") from exc
    if not chunk:
        raise NotifyTransportError("el servidor SMTP cerró la conexión")
    try:
        reply = chunk.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise NotifyTransportError("la respuesta SMTP no es UTF-8") from exc
    if not smtp_ok(reply, code):
        raise NotifyTransportError(f"respuesta SMTP inesperada: se esperaba {code}")


def _close_quiet(sock: Any) -> None:
    """Cierre best-effort del socket (el ``defer`` de Blood: un cierre
    fallido no puede dejar la conexión colgada)."""
    try:
        sock.close()
    except OSError:
        pass


def smtp_deliver(cfg: EmailConfig, draft: AlertDraft) -> None:
    """Entrega por SMTP: conversación completa (saludo → EHLO → MAIL FROM →
    RCPT TO por destinatario → DATA → bloque → QUIT), cada respuesta
    verificada por código. Lo comparten ``Notifier.Email`` y
    ``Notifier.Auto``."""
    if not cfg.to:
        raise NotifyTransportError("el email de alerta no tiene destinatario")
    sock = _smtp_connect(cfg.host, cfg.port)
    try:
        _expect_reply(sock, "220")
        _send_line(sock, "EHLO mamori")
        _expect_reply(sock, "250")
        _send_line(sock, f"MAIL FROM:<{cfg.from_}>")
        _expect_reply(sock, "250")
        for rcpt in cfg.to:
            _send_line(sock, f"RCPT TO:<{rcpt}>")
            _expect_reply(sock, "250")
        _send_line(sock, "DATA")
        _expect_reply(sock, "354")
        _send_line(sock, smtp_data(draft, cfg))
        _expect_reply(sock, "250")
        _send_line(sock, "QUIT")
    finally:
        _close_quiet(sock)


@dataclass(frozen=True)
class NotifyConfig:
    """Configuración de recepción (método + objetivos), leída del
    entorno."""

    #: log | webhook | email (denegar por defecto: lo demás es
    #: UnknownMethod al entregar).
    method: str
    #: Endpoint del webhook (method=webhook).
    webhook_url: str
    #: Host del relay SMTP (method=email).
    smtp_host: str
    #: Puerto SMTP (default 25; ilegible → 25).
    smtp_port: int
    #: Remitente del correo (method=email).
    mail_from: str
    #: Destinatarios del correo (separados por coma).
    mail_to: list[str]


def _split_commas(s: str) -> list[str]:
    """Divide una lista separada por comas (los segmentos vacíos se
    descartan)."""
    return [segment for segment in s.split(",") if segment]


def notify_config_from_env() -> NotifyConfig:
    """Lee la configuración de recepción del entorno: MAMORI_NOTIFY
    (default log), MAMORI_WEBHOOK_URL, MAMORI_SMTP_HOST, MAMORI_SMTP_PORT
    (default 25), MAMORI_MAIL_FROM, MAMORI_MAIL_TO (coma-separados).
    Default seguro: log — la alerta nunca se pierde en silencio aunque falte
    configuración."""
    port_raw = os.environ.get("MAMORI_SMTP_PORT", "")
    smtp_port = 25
    if port_raw:
        try:
            parsed = int(port_raw)
        except ValueError:
            parsed = 25  # puerto ilegible → default documentado
        if parsed > 0:
            smtp_port = parsed
    return NotifyConfig(
        method=os.environ.get("MAMORI_NOTIFY", "") or "log",
        webhook_url=os.environ.get("MAMORI_WEBHOOK_URL", ""),
        smtp_host=os.environ.get("MAMORI_SMTP_HOST", ""),
        smtp_port=smtp_port,
        mail_from=os.environ.get("MAMORI_MAIL_FROM", ""),
        mail_to=_split_commas(os.environ.get("MAMORI_MAIL_TO", "")),
    )


def notify(cfg: NotifyConfig, draft: AlertDraft) -> None:
    """Despacho por método (``Notifier.Auto``): la elección vive en el
    entorno al arrancar. Denegar por defecto: un método desconocido es
    UnknownMethod — nunca un «entregado» en silencio."""
    if cfg.method == "log":
        log_deliver(draft)
    elif cfg.method == "webhook":
        webhook_deliver(cfg.webhook_url, draft)
    elif cfg.method == "email":
        smtp_deliver(
            EmailConfig(
                host=cfg.smtp_host,
                from_=cfg.mail_from,
                to=cfg.mail_to,
                port=cfg.smtp_port,
            ),
            draft,
        )
    else:
        raise NotifyUnknownMethodError(
            "método de recepción no reconocido: usa log, webhook o email"
        )


# ---------------------------------------------------------------------------
# Creación de la alerta en el SIEM (nivel 2, con puerta)
# ---------------------------------------------------------------------------


def index_alert(store: OpenSearchConfig, index: str, draft: AlertDraft) -> None:
    """Registra la alerta en el almacén del SIEM (indexer) para que quede
    visible en los dashboards y sea trazable.

    Nivel 2 con puerta: esta es la única vía de escritura del stack — los
    adaptadores de lectura (wazuh/opensearch) siguen denegándola
    (WriteDenied) — y solo la llama el flujo de aprobación (ApprovalGate): la
    acción propuesta se ejecuta con aprobación humana y su registro como
    alerta sigue el mismo ritmo. Denegar por defecto: status no-2xx del
    indexer es ``OpenSearchHttpError`` (el borrador no se da por creado);
    fallo de red es ``NotifyTransportError``.
    """
    base = normalize_base(store.base)
    url = f"{base}/{index}/_doc"
    payload = _json_compact(asdict(draft))
    auth = auth_header(store)
    headers = {"Authorization": auth} if auth else None
    status, _body = _send(
        "POST",
        url,
        headers=headers,
        body=payload,
        timeout_s=store.timeout_ms / 1000.0,
        verify_ssl=store.verify_ssl,
    )
    if not 200 <= status < 300:
        raise OpenSearchHttpError(status, f"el servidor respondió con status {status}")


def index_config_from_env() -> OpenSearchConfig | None:
    """Lee la configuración del indexer del SIEM del entorno:
    MAMORI_INDEXER_URL (base) + MAMORI_INDEXER_API_KEY (opcional).

    Denegar por defecto: sin MAMORI_INDEXER_URL no hay escritura al SIEM
    (None) — la alerta la entrega el Notifier pero no se registra en el
    indexer; nunca se adivina una base.
    """
    base = os.environ.get("MAMORI_INDEXER_URL", "")
    if not base:
        return None
    api_key = os.environ.get("MAMORI_INDEXER_API_KEY", "") or None
    return OpenSearchConfig(base=base, api_key=api_key, timeout_ms=30_000)


def alert_index_from_env() -> str:
    """Índice donde se registran las alertas (MAMORI_INDEXER_INDEX;
    default mamori-alertas)."""
    return os.environ.get("MAMORI_INDEXER_INDEX", "") or "mamori-alertas"
