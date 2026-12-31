"""Tests del adaptador OpenSearch (puerto tipado de ``OpenSearchAdapter``).

Sin red: stub determinista que sustituye la costura ``_send`` (espejo de
``http.Client.Stub`` de Blood). Cubre el contrato que el puerto hereda del
original Python: POST del query DSL con Authorization ApiKey, GET con params,
header Basic base64, normalización de barra final y status no-2xx tipado.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import pytest

from mamori.adapters.opensearch import (
    OpenSearchBadResponseError,
    OpenSearchConfig,
    OpenSearchHttpError,
    auth_header,
    normalize_base,
    read,
    search,
)
from mamori.adapters.opensearch import client as opensearch_client

# ── Andamiaje ─────────────────────────────────────────────────────────────────


def _cfg_noauth() -> OpenSearchConfig:
    """Config sin credenciales para el GET con params."""
    return OpenSearchConfig(base="http://localhost:9200")


def _cfg_apikey() -> OpenSearchConfig:
    """Config con clave de API."""
    return OpenSearchConfig(base="https://search.example:9200", api_key="abc123")


def _cfg_basic() -> OpenSearchConfig:
    """Config básica (usuario/contraseña)."""
    return OpenSearchConfig(
        base="http://localhost:9200", username="analyst", password="s3cret"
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
        body: str | None = None,
        timeout_s: float = 30.0,
        verify_ssl: bool = True,
    ) -> tuple[int, bytes]:
        self.requests.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers or {}),
                "body": body,
            }
        )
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


def _auth_of(stub: _StubSend) -> str:
    """Header Authorization de la primera petición registrada."""
    if not stub.requests:
        return ""
    return stub.requests[0]["headers"].get("Authorization", "")


# ── Contrato del puerto ──────────────────────────────────────────────────────


def test_search_hace_post_con_query_dsl_y_api_key(stub: _StubSend) -> None:
    stub.route("POST", "/logs-*/_search", 200, '{"hits": {"total": {"value": 3}}}')
    out = search(_cfg_apikey(), "logs-*", '{"query": {"match_all": {}}}')
    assert out == '{"hits": {"total": {"value": 3}}}'
    assert len(stub.requests) == 1
    assert _auth_of(stub) == "ApiKey abc123"
    # El cuerpo viaja crudo (fiel a ClientBody.Json de Blood).
    assert stub.requests[0]["body"] == '{"query": {"match_all": {}}}'


def test_read_hace_get_con_params(stub: _StubSend) -> None:
    stub.route("GET", "/_cluster/health", 200, '{"count": 1}')
    out = read(_cfg_noauth(), "_cluster/health", [("timeout", "5s")])
    assert out == '{"count": 1}'
    assert len(stub.requests) == 1
    assert stub.requests[0]["url"] == "http://localhost:9200/_cluster/health?timeout=5s"


def test_header_basic_con_base64(stub: _StubSend) -> None:
    stub.route("GET", "/_cluster/health", 200, "{}")
    read(_cfg_basic(), "_cluster/health", [])
    # base64("analyst:s3cret") = "YW5hbHlzdDpzZWNyZXQ="
    assert _auth_of(stub) == "Basic YW5hbHlzdDpzM2NyZXQ="


def test_auth_header_sin_credenciales_es_vacia() -> None:
    assert auth_header(_cfg_noauth()) == ""


def test_barra_final_se_normaliza() -> None:
    assert normalize_base("http://localhost:9200/") == "http://localhost:9200"
    assert normalize_base("http://localhost:9200") == "http://localhost:9200"


def test_status_no_2xx_es_http_error(stub: _StubSend) -> None:
    stub.route("GET", "/_cluster/health", 503, "unavailable")
    with pytest.raises(OpenSearchHttpError) as exc_info:
        read(_cfg_noauth(), "_cluster/health", [])
    assert exc_info.value.status == 503


def test_cuerpo_no_utf8_es_bad_response(stub: _StubSend) -> None:
    stub.route("GET", "/_cluster/health", 200, b"\xff\xfe\x00")
    with pytest.raises(OpenSearchBadResponseError):
        read(_cfg_noauth(), "_cluster/health", [])
