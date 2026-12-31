"""Adaptador de OpenSearch — consulta de índices de logs (puerto tipado de
``OpenSearchAdapter`` en client.py).

Nivel 0: solo lectura. La escritura al índice (borrar/crear documentos) no
existe aquí — denegar por defecto: las acciones de nivel 2 pasan por
ApprovalGate con un adaptador de acción (``OpenSearchWriteDeniedError``
documenta esa superficie). Las funciones son puras sobre configuración y
texto; el transporte es ``_send`` (httpx en producción, stub determinista en
pruebas — espejo de la capa ``http.Client`` de Blood: Live en producción,
Client.Stub en pruebas).

Autenticación aceptada: clave de API (``Authorization: ApiKey``) o básica
(usuario/contraseña → Basic base64). ``verify_ssl`` vive en la configuración
(el original lo traía; en Blood la decisión vive en la capa de transporte —
aquí el adaptador posee el transporte httpx). False existe solo para
certificados autofirmados del homelab; en producción la verificación queda
activada.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from urllib.parse import quote, urlencode


class OpenSearchError(Exception):
    """Error del adaptador OpenSearch (tipados: denegar por defecto)."""


class OpenSearchHttpError(OpenSearchError):
    """El servidor respondió con un status no-2xx (espejo de
    ``OpenSearchError.Http`` de Blood)."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


class OpenSearchBadResponseError(OpenSearchError):
    """El cuerpo de la respuesta no se pudo leer/parsear (espejo de
    ``OpenSearchError.BadResponse`` de Blood)."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


class OpenSearchWriteDeniedError(OpenSearchError):
    """La escritura al índice no existe en el adaptador de nivel 0 (espejo de
    ``OpenSearchError.WriteDenied`` de Blood)."""

    def __init__(self, index: str):
        super().__init__(
            f"la escritura al índice no existe en el adaptador de nivel 0: {index}"
        )
        self.index = index


class OpenSearchTransportError(OpenSearchError):
    """Fallo de red contra el indexer (espejo de ``http.ClientError`` de
    Blood, que en Python queda bajo el paraguas tipado del adaptador)."""


class OpenSearchRequestError(OpenSearchTransportError):
    """No se pudo contactar al indexer (espejo de
    ``http.ClientError.Request``)."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


class OpenSearchResponseError(OpenSearchTransportError):
    """Respuesta de red ilegible del indexer (espejo de
    ``http.ClientError.Response``)."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class OpenSearchConfig:
    """Configuración del adaptador (host + credenciales + timeout)."""

    #: Base sin barra final (se normaliza con ``normalize_base``).
    base: str
    #: Clave de API (Authorization: ApiKey ...).
    api_key: str | None = None
    #: Usuario básico (con contraseña).
    username: str | None = None
    password: str | None = None
    #: Timeout en milisegundos (el original usaba segundos; se conservan
    #: ambos: 30.0 s = 30_000 ms).
    timeout_ms: int = 30_000
    #: Verificación TLS: False solo para certificados autofirmados del
    #: homelab (fiel al ``verify_ssl`` del original); en producción True.
    verify_ssl: bool = True


def normalize_base(host: str) -> str:
    """Normaliza la base: quita la barra final (fiel a ``host.rstrip("/")``
    del original)."""
    return host.rstrip("/")


def auth_header(cfg: OpenSearchConfig) -> str:
    """Construye el header Authorization de la configuración.

    - api_key → "ApiKey <clave>" (prioridad sobre lo básico, como el
      original).
    - username/password → "Basic <base64 de usuario:contraseña>".
    - sin credenciales → cadena vacía (la capa de transporte decide si el
      servidor la rechaza; el adaptador no adivina).

    El base64 es el estándar RFC 4648 (con padding), como ``base64.b64encode``.
    """
    if cfg.api_key is not None:
        return f"ApiKey {cfg.api_key}"
    if cfg.username is not None:
        password = cfg.password if cfg.password is not None else ""
        token = base64.b64encode(f"{cfg.username}:{password}".encode()).decode(
            "ascii"
        )
        return f"Basic {token}"
    return ""


def _send(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    timeout_s: float = 30.0,
    verify_ssl: bool = True,
) -> tuple[int, bytes]:
    """Transporte vivo (httpx) — espejo de la capa ``http.Client`` de Blood.

    Las pruebas sustituyen esta costura por un stub determinista (sin red).
    ``body`` es texto JSON crudo (se envía tal cual, como ``ClientBody.Json``
    de Blood). Los fallos de red son tipados: fase de conexión →
    ``OpenSearchRequestError``; fase de respuesta → ``OpenSearchResponseError``
    (espejo de ``http.ClientError``).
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
    except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
        raise OpenSearchRequestError(f"no se pudo contactar al indexer: {exc}") from exc
    except httpx.HTTPError as exc:
        raise OpenSearchResponseError(
            f"respuesta de red ilegible del indexer: {exc}"
        ) from exc
    return resp.status_code, resp.content


def _decode_body(body: bytes) -> str:
    """Decodifica el cuerpo de la respuesta como UTF-8; cuerpo no-UTF8 →
    BadResponse tipado (denegar por defecto en vez de interpretar basura)."""
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OpenSearchBadResponseError("el cuerpo de la respuesta no es UTF-8") from exc


def _auth_headers(cfg: OpenSearchConfig) -> dict[str, str]:
    """Headers de la request a partir de la configuración (Authorization)."""
    auth = auth_header(cfg)
    return {"Authorization": auth} if auth else {}


def read(cfg: OpenSearchConfig, query: str, params: list[tuple[str, str]]) -> str:
    """GET a una ruta de la API (``read`` del original: ``_cluster/health``,
    ``índice/_count``...). La query es la ruta completa de la API y llega de
    datos internos, no del usuario final, como en el original Python.
    ``lstrip("/")``: solo se quitan las barras iniciales. params se añaden
    codificados (fiel a ``params=dict`` de httpx: percent-encoding RFC 3986)."""
    url = f"{cfg.base}/{query.lstrip('/')}"
    if params:
        url += "?" + urlencode(params, quote_via=quote)
    status, body = _send(
        "GET",
        url,
        headers=_auth_headers(cfg),
        timeout_s=cfg.timeout_ms / 1000.0,
        verify_ssl=cfg.verify_ssl,
    )
    if not 200 <= status < 300:
        raise OpenSearchHttpError(status, f"el servidor respondió con status {status}")
    return _decode_body(body)


def search(cfg: OpenSearchConfig, index: str, body: str) -> str:
    """POST a ``{índice}/_search`` con un cuerpo de query DSL (``search`` del
    original). Devuelve el cuerpo crudo: quien consume lo parsea con su
    propia disciplina (p. ej. ``mamori.telemetry``)."""
    status, text = _send(
        "POST",
        f"{cfg.base}/{index}/_search",
        headers=_auth_headers(cfg),
        body=body,
        timeout_s=cfg.timeout_ms / 1000.0,
        verify_ssl=cfg.verify_ssl,
    )
    if not 200 <= status < 300:
        raise OpenSearchHttpError(status, f"el servidor respondió con status {status}")
    return _decode_body(text)
