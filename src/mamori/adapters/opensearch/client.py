"""Adaptador de OpenSearch para consulta de índices de logs (nivel 0: solo lectura).

Autenticación aceptada: clave de API (``Authorization: ApiKey``) o básica
(usuario/contraseña). ``verify_ssl=False`` existe solo para certificados
autofirmados del homelab; en producción la verificación queda activada.
"""

from __future__ import annotations

import base64
from typing import Any

from mamori.adapters.cliente import BaseAdapter


class OpenSearchAdapter(BaseAdapter):
    """Adaptador de solo lectura para índices de OpenSearch."""

    def __init__(
        self,
        host: str,
        *,
        api_key: str | None = None,
        username: str | None = None,
        password: str | None = None,
        verify_ssl: bool = True,
        timeout: float = 30.0,
    ):
        self.base = host.rstrip("/")
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self._headers: dict[str, str] = {}
        if api_key:
            self._headers["Authorization"] = f"ApiKey {api_key}"
        elif username is not None:
            token = base64.b64encode(f"{username}:{password or ''}".encode()).decode()
            self._headers["Authorization"] = f"Basic {token}"

    def read(self, query: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Hace GET a una ruta de la API (p. ej. ``_cluster/health`` o
        ``índice/_count``)."""
        import httpx

        resp = httpx.get(
            f"{self.base}/{query.lstrip('/')}",
            headers=self._headers,
            params=params or {},
            verify=self.verify_ssl,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.json()

    def search(self, index: str, body: dict[str, Any]) -> dict[str, Any]:
        """Hace POST a ``{índice}/_search`` con un cuerpo de query DSL."""
        import httpx

        resp = httpx.post(
            f"{self.base}/{index.lstrip('/')}/_search",
            json=body,
            headers=self._headers,
            verify=self.verify_ssl,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.json()
