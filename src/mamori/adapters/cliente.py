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
