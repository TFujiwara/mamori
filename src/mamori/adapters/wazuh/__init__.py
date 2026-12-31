"""Adaptador de Wazuh — consultas tipadas al API del SIEM (nivel 0: solo
lectura; la escritura se deniega)."""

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

__all__ = [
    "WazuhAgent",
    "WazuhBadResponseError",
    "WazuhConfig",
    "WazuhError",
    "WazuhHttpError",
    "WazuhRequestError",
    "WazuhResponseError",
    "WazuhTransportError",
    "WazuhWriteDeniedError",
    "authenticate",
    "get_agents",
    "get_alert",
    "read",
    "wazuh_config_from_env",
    "write",
]
