"""Interfaz base de adaptadores vía MCP."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class BaseAdapter(ABC):
    """Base para todos los adaptadores de herramientas externas."""

    @abstractmethod
    def read(self, query: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Lee datos de la herramienta. Nivel 0: solo lectura."""
        ...

    def write(self, *args, **kwargs):
        """Escritura: DENEGADO por defecto."""
        raise PermissionError(
            "Este adaptador no tiene permisos de escritura. "
            "Las acciones de respuesta requieren un adaptador de nivel 2 con aprobación humana."
        )


class WazuhAdapter(BaseAdapter):
    """Adaptador de Wazuh para consultas al SIEM."""

    def __init__(self, host: str, port: int = 55000, user: str = "mamori", password: str = "", verify_ssl: bool = False):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.verify_ssl = verify_ssl
        self._token = None

    def _ensure_auth(self):
        if self._token is None:
            import httpx
            resp = httpx.post(
                f"https://{self.host}:{self.port}/security/user/auth",
                json={"username": self.user, "password": self.password},
                verify=self.verify_ssl,
            )
            resp.raise_for_status()
            self._token = resp.json()["data"]["token"]

    def read(self, query: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._ensure_auth()
        import httpx
        headers = {"Authorization": f"Bearer {self._token}"}
        resp = httpx.get(
            f"https://{self.host}:{self.port}/{query}",
            headers=headers,
            params=params or {},
            verify=self.verify_ssl,
        )
        resp.raise_for_status()
        return resp.json()

    def get_alert(self, alert_id: str) -> dict[str, Any]:
        return self.read(f"alerts/{alert_id}")
