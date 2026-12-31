"""Adaptador de Wazuh — consultas tipadas al API del SIEM (nivel 0: solo
lectura; la escritura se deniega) y escrituras de nivel 2 solo vía
ApprovalGate: alta/baja de sondas (``inventory``) y contención vía
active-response (``manager``, capa unificada ``WazuhManagerAdapter``)."""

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
from mamori.adapters.wazuh.inventory import ProbeResult, register_probe
from mamori.adapters.wazuh.manager import (
    ActiveResponseConfig,
    ContainmentResult,
    WazuhManagerAdapter,
    active_response_config_from_env,
    build_wazuh_manager_registry,
)

__all__ = [
    "ActiveResponseConfig",
    "ContainmentResult",
    "ProbeResult",
    "WazuhAgent",
    "WazuhBadResponseError",
    "WazuhConfig",
    "WazuhError",
    "WazuhHttpError",
    "WazuhManagerAdapter",
    "WazuhRequestError",
    "WazuhResponseError",
    "WazuhTransportError",
    "WazuhWriteDeniedError",
    "active_response_config_from_env",
    "authenticate",
    "build_wazuh_manager_registry",
    "get_agents",
    "get_alert",
    "read",
    "register_probe",
    "wazuh_config_from_env",
    "write",
]
