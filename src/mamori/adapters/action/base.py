"""Adaptadores de acción de Mamori (nivel 2: ejecución con aprobación).

Separación del diseño: los adaptadores de **lectura** (nivel 0) implementan
``BaseAdapter.read()``; los de **acción** (nivel 2) implementan ``ActionAdapter``
y solo se ejecutan a través de la ``ApprovalGate`` tras aprobación humana y
pasar el motor de políticas (nivel, alcance, ritmo).

Un adaptador de acción real (EDR, firewall, identidad) es específico de la
organización: se implementa aquí la interfaz y se inyecta en la puerta. Para
pruebas y como plantilla existe ``DryRunActionAdapter``, que registra la
acción sin efectos sobre sistemas reales.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class ActionAdapter(ABC):
    """Interfaz de un adaptador de acción reversible (nivel 2).

    Contrato: ``execute`` y ``reverse`` son operaciones simétricas. Ninguna se
    invoca directamente: la ``ApprovalGate`` las invoca solo tras aprobación y
    comprobación de política.
    """

    #: Tipo de acción que gestiona este adaptador (debe estar en ACTION_REGISTRY).
    action_type: str

    @property
    @abstractmethod
    def reversible(self) -> bool:
        """True si este adaptador puede deshacer la acción (``reverse``)."""
        ...

    @abstractmethod
    def execute(self, target: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Ejecuta la acción sobre `target`. Devuelve un resultado serializable."""
        ...

    @abstractmethod
    def reverse(self, target: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Deshace la acción sobre `target` (operación inversa)."""
        ...
