"""Nomenclatura de productos sobre perfiles de permiso (v1.0).

Espejo Python de ``agents/profile.blood``. Cuatro productos con nombre
propio sobre tres perfiles de permisos. Los permisos se definen por perfil,
no por nombre de producto: un agente nuevo de lectura hereda el nivel 0 sin
tocar la política.

- **Watch** (lector, nivel 0): leer telemetría cruda, agrupar alertas en
  casos. Ninguna herramienta que actúe.
- **Hunt** (lector, nivel 0): investigar y correlacionar, solo con consultas
  de lectura. Ninguna herramienta que actúe.
- **Harden** (ingeniero, nivel 1): redactar propuestas y reglas en borrador
  (Sigma, YARA). No ve telemetría cruda; no ejecuta.
- **Contain** (responsable, nivel 2): ejecutar una acción ya aprobada con su
  identificador. No actúa sin aprobación; no lee texto libre.

Watch y Hunt comparten perfil y no comparten herramientas con Contain.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from mamori.adapters.velociraptor.client import assert_readonly_vql
from mamori.core.approval import ApprovalError, ApprovalGate
from mamori.core.policy import PermissionLevel, ScopeRule


class AgentProduct(Enum):
    """Los cuatro productos con nombre propio."""

    WATCH = "watch"
    """Lector: telemetría cruda y agrupación de alertas en casos."""

    HUNT = "hunt"
    """Lector: investigación y correlación con consultas de lectura."""

    HARDEN = "harden"
    """Ingeniero: borradores de propuestas y reglas (Sigma, YARA)."""

    CONTAIN = "contain"
    """Responsable: ejecución de acciones ya aprobadas, por identificador."""


class AgentProfile(Enum):
    """Los tres perfiles de permiso.

    Los nombres son los históricos del registro de auditoría
    (reader/engineer/responder): la migración de nombres se hace al leer
    (``core.audit.audit_actor_equivalent``), nunca reescribiendo lo firmado.
    """

    READER = "reader"
    ENGINEER = "engineer"
    RESPONDER = "responder"


class AgentTool(Enum):
    """Herramientas que un producto puede usar."""

    READ_TELEMETRY = "read_telemetry"
    """Leer telemetría cruda a través de los adaptadores (nivel 0)."""

    GROUP_ALERTS = "group_alerts"
    """Agrupar alertas en casos (nivel 0)."""

    INVESTIGATE = "investigate"
    """Investigar y correlacionar con consultas de lectura (nivel 0)."""

    DRAFT_RULES = "draft_rules"
    """Redactar borradores de reglas y propuestas (nivel 1)."""

    EXECUTE_APPROVED = "execute_approved"
    """Ejecutar una acción ya aprobada, solo con su identificador (nivel 2)."""


_PRODUCT_PROFILE: dict[AgentProduct, AgentProfile] = {
    AgentProduct.WATCH: AgentProfile.READER,
    AgentProduct.HUNT: AgentProfile.READER,
    AgentProduct.HARDEN: AgentProfile.ENGINEER,
    AgentProduct.CONTAIN: AgentProfile.RESPONDER,
}

_PROFILE_LEVEL: dict[AgentProfile, PermissionLevel] = {
    AgentProfile.READER: PermissionLevel.OBSERVE,
    AgentProfile.ENGINEER: PermissionLevel.PROPOSE,
    AgentProfile.RESPONDER: PermissionLevel.ACT_APPROVED,
}

_PRODUCT_TOOLS: dict[AgentProduct, list[AgentTool]] = {
    AgentProduct.WATCH: [AgentTool.READ_TELEMETRY, AgentTool.GROUP_ALERTS],
    AgentProduct.HUNT: [AgentTool.READ_TELEMETRY, AgentTool.INVESTIGATE],
    AgentProduct.HARDEN: [AgentTool.DRAFT_RULES],
    AgentProduct.CONTAIN: [AgentTool.EXECUTE_APPROVED],
}


def product_profile(product: AgentProduct) -> AgentProfile:
    """Perfil de permiso de cada producto (fiel a la tabla del diseño)."""
    return _PRODUCT_PROFILE[product]


def profile_level(profile: AgentProfile) -> PermissionLevel:
    """Nivel de permiso del perfil: los permisos viven en el perfil, no en el
    nombre del producto."""
    return _PROFILE_LEVEL[profile]


def product_level(product: AgentProduct) -> PermissionLevel:
    """Nivel de permiso de un producto (atajo: producto → perfil → nivel)."""
    return profile_level(product_profile(product))


def product_name(product: AgentProduct) -> str:
    """Nombre del producto para el registro de auditoría y la interfaz."""
    return product.value


def profile_name(profile: AgentProfile) -> str:
    """Nombre histórico del perfil (lo que ya puede existir en registros
    firmados: reader/engineer/responder)."""
    return profile.value


def product_tools(product: AgentProduct) -> list[AgentTool]:
    """Herramientas permitidas para cada producto (denegar por defecto: lo
    que no se lista aquí, no existe para el producto)."""
    return list(_PRODUCT_TOOLS[product])


def product_can(product: AgentProduct, tool: AgentTool) -> bool:
    """¿El producto puede usar la herramienta? Denegar por defecto."""
    return tool in _PRODUCT_TOOLS[product]


def hunt_query_level(vql: str, scope: list[ScopeRule]) -> PermissionLevel:
    """Nivel de permiso de una consulta VQL de Hunt.

    Hunt entra en el nivel 0 solo mientras sus consultas de Velociraptor sean
    de lectura y acotadas:

    1. La guarda de solo lectura del adaptador (SELECT/LET, sin funciones con
       efectos) debe pasar. Cualquier consulta con efectos (hunt/collect/
       upload/exec/red) puede tocar el endpoint: nivel 2 con aprobación.
    2. Acotada: el caso debe tener alcance explícito y la consulta debe
       mencionar al menos un recurso del alcance. Sin alcance explícito la
       consulta no está acotada a nada — puede tocar cualquier endpoint —
       denegar por defecto: nivel 2 con aprobación.
    """
    # 1. Solo lectura: cualquier fallo de la guarda sube a nivel 2. La guarda
    #    Python lanza PermissionError (consulta no SELECT/LET o función con
    #    efectos); los errores de transporte del adaptador tampoco son nivel 0.
    try:
        assert_readonly_vql(vql)
    except PermissionError:
        return PermissionLevel.ACT_APPROVED
    # 2. Acotada: sin alcance explícito no hay acotamiento (denegar por
    #    defecto); con alcance, la consulta debe mencionar un recurso suyo.
    if not scope:
        return PermissionLevel.ACT_APPROVED
    query = vql.lower()
    for rule in scope:
        if rule.resource_id.lower() in query:
            return PermissionLevel.OBSERVE
    return PermissionLevel.ACT_APPROVED


class ContainAgent:
    """Contain (responsable, nivel 2).

    Contain ejecuta una acción ya aprobada, solo con su identificador: nunca
    texto libre. La puerta exige estado aprobado, nivel 2, alcance explícito
    y ritmo; aquí solo se exige que exista un identificador (denegar por
    defecto ante id vacío).

    Contain no cambia el estado de un caso a «contenido» por sí solo: ejecuta
    la acción aprobada y deja el rastro en el registro de auditoría.
    """

    def __init__(self, gate: ApprovalGate):
        self.gate = gate

    def run(self, approval_id: str) -> dict[str, Any]:
        """Ejecuta la acción aprobada ``approval_id`` y devuelve el resultado
        de la puerta (``status``/``result``)."""
        if not approval_id.strip():
            raise ApprovalError(
                "Contain: se exige el identificador de una acción aprobada "
                "(nunca texto libre)"
            )
        return self.gate.execute(approval_id)