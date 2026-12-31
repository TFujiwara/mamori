"""Adaptador de Wazuh — consultas tipadas al API del SIEM (nivel 0: solo
lectura; la escritura se deniega) y escrituras de inventario de nivel 2
(alta/baja de sondas, solo vía ApprovalGate)."""

from mamori.adapters.wazuh.client import (
    WazuhAgent,
    WazuhBadResponseError,
    WazuhConfig,
    WazuhError,
    WazuhHttpError,
    WazuhRequestError,
    WazuhResponseError,
    WazuhTransportError,
    WazuhWriteDeniedError,
    authenticate,
    get_agents,
    get_alert,
    read,
    wazuh_config_from_env,
    write,
)
from mamori.adapters.wazuh.inventory import (
    ProbeResult,
    WazuhInventoryAdapter,
    build_inventory_registry,
    register_probe,
)

__all__ = [
    "ProbeResult",
    "WazuhAgent",
    "WazuhBadResponseError",
    "WazuhConfig",
    "WazuhError",
    "WazuhHttpError",
    "WazuhInventoryAdapter",
    "WazuhRequestError",
    "WazuhResponseError",
    "WazuhTransportError",
    "WazuhWriteDeniedError",
    "authenticate",
    "build_inventory_registry",
    "get_agents",
    "get_alert",
    "read",
    "register_probe",
    "wazuh_config_from_env",
    "write",
]
