"""Agentes de Mamori.

Cuatro productos con nombre propio sobre tres perfiles de permisos (v1.0):

- ``Watch``    — lector (nivel 0): telemetría cruda y agrupación de alertas.
- ``Hunt``     — lector (nivel 0): investigación con consultas de lectura.
- ``Harden``   — ingeniero (nivel 1): borradores de reglas (Sigma, YARA).
- ``Contain``  — responsable (nivel 2): ejecución de acciones aprobadas.

Los agentes históricos (documento de diseño) se mantienen:

- ``ReaderAgent``   — nivel 0 (observar): triaje y hunting, sin acciones.
- ``EngineerAgent`` — nivel 1 (proponer): borradores de reglas Sigma.
- ``ResponderAgent``— nivel 1 (proponer): acciones de respuesta pendientes de
  aprobación humana; la ejecución (nivel 2) pasa por ``ApprovalGate``.
- ``PreventionAgent``— nivel 1 (proponer): análisis del scope, contramedidas
  al ``ApprovalGate`` y diseños (honeypots, sondas) para decisión humana.
"""

from mamori.agents.engineer.agent import EngineerAgent, harden_facts_ok
from mamori.agents.prevention.agent import PreventionAgent, PreventionOutcome
from mamori.agents.products import (
    AgentProduct,
    AgentProfile,
    AgentTool,
    ContainAgent,
    hunt_query_level,
    product_can,
    product_level,
    product_name,
    product_profile,
    product_tools,
    profile_level,
    profile_name,
)
from mamori.agents.reader.agent import ReaderAgent, TelemetryDatum
from mamori.agents.responder.agent import ResponderAgent

__all__ = [
    "AgentProduct",
    "AgentProfile",
    "AgentTool",
    "ContainAgent",
    "EngineerAgent",
    "PreventionAgent",
    "PreventionOutcome",
    "ReaderAgent",
    "ResponderAgent",
    "TelemetryDatum",
    "harden_facts_ok",
    "hunt_query_level",
    "product_can",
    "product_level",
    "product_name",
    "product_profile",
    "product_tools",
    "profile_level",
    "profile_name",
]