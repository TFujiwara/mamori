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
from mamori.adapters.velociraptor import (
    VelociraptorAdapter,
    VelociraptorBadResponseError,
    VelociraptorError,
    VelociraptorTransportError,
)
from mamori.adapters.yara import (
    FixedYaraEngine,
    LegitFile,
    LiveYaraEngine,
    ScanLimits,
    YaraBadRule,
    YaraEngine,
    YaraEngineError,
    YaraError,
    YaraFalsePositive,
    default_scan_limits,
    propose_yara_rule,
    scan_params_ok,
    validate_yara_rule,
)

__all__ = [
    "ActionAdapter",
    "BaseAdapter",
    "DryRunActionAdapter",
    "FixedYaraEngine",
    "LegitFile",
    "LiveYaraEngine",
    "OpenSearchAdapter",
    "ScanLimits",
    "SigmaAdapter",
    "VelociraptorAdapter",
    "VelociraptorBadResponseError",
    "VelociraptorError",
    "VelociraptorTransportError",
    "WazuhAdapter",
    "YaraBadRule",
    "YaraEngine",
    "YaraEngineError",
    "YaraError",
    "YaraFalsePositive",
    "build_dry_run_registry",
    "default_scan_limits",
    "propose_yara_rule",
    "scan_params_ok",
    "validate_yara_rule",
]
