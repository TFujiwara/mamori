"""Adaptadores de Mamori: un paquete por herramienta.

``BaseAdapter`` y ``WazuhAdapter`` viven en ``cliente`` (v0.1); el resto
sigue la estructura de un paquete por herramienta de
``docs/writing-an-adapter.md``. Los adaptadores de **acción** (nivel 2) viven
en ``adapters.action`` y solo se ejecutan vía ``ApprovalGate``.
"""

from mamori.adapters.action import ActionAdapter, DryRunActionAdapter, build_dry_run_registry
from mamori.adapters.cliente import BaseAdapter, WazuhAdapter
from mamori.adapters.opensearch import OpenSearchAdapter
from mamori.adapters.sigma import SigmaAdapter
from mamori.adapters.velociraptor import VelociraptorAdapter

__all__ = [
    "ActionAdapter",
    "BaseAdapter",
    "DryRunActionAdapter",
    "OpenSearchAdapter",
    "SigmaAdapter",
    "VelociraptorAdapter",
    "WazuhAdapter",
    "build_dry_run_registry",
]
