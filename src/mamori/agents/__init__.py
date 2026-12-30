"""Agentes de Mamori.

Tres agentes con niveles de permiso distintos (documento de diseño):

- ``ReaderAgent``   — nivel 0 (observar): triaje y hunting, sin acciones.
- ``EngineerAgent`` — nivel 1 (proponer): borradores de reglas Sigma.
- ``ResponderAgent``— nivel 1 (proponer): acciones de respuesta pendientes de
  aprobación humana; la ejecución (nivel 2) pasa por ``ApprovalGate``.
"""

from mamori.agents.engineer.agent import EngineerAgent
from mamori.agents.reader.agent import ReaderAgent
from mamori.agents.responder.agent import ResponderAgent

__all__ = ["EngineerAgent", "ReaderAgent", "ResponderAgent"]
