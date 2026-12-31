"""Adaptadores de Mamori: un paquete por herramienta.

``BaseAdapter`` vive en ``cliente`` (v0.1); el resto sigue la estructura de
un paquete por herramienta de ``docs/writing-an-adapter.md``. El adaptador de
**Wazuh** es tipado y funcional (``adapters.wazuh``): autenticación, lecturas,
assets afectados y denegación de escritura — el ``WazuhAdapter`` de clases
(v0.1) quedó reemplazado por él. Los adaptadores de **acción** (nivel 2)
viven en ``adapters.action`` y solo se ejecutan vía ``ApprovalGate``.
"""

from mamori.adapters.action import ActionAdapter, DryRunActionAdapter, build_dry_run_registry
from mamori.adapters.cliente import BaseAdapter
from mamori.adapters.opensearch import (
    OpenSearchBadResponseError,
    OpenSearchConfig,
    OpenSearchError,
    OpenSearchHttpError,
    OpenSearchRequestError,
    OpenSearchResponseError,
    OpenSearchTransportError,
    OpenSearchWriteDeniedError,
)
from mamori.adapters.sigma import SigmaAdapter
from mamori.adapters.velociraptor import (
    VelociraptorAdapter,
    VelociraptorBadResponseError,
    VelociraptorError,
    VelociraptorTransportError,
)
from mamori.adapters.wazuh import (
    WazuhAgent,
    WazuhBadResponseError,
    WazuhConfig,
    WazuhError,
    WazuhHttpError,
    WazuhRequestError,
    WazuhResponseError,
    WazuhTransportError,
    WazuhWriteDeniedError,
    wazuh_config_from_env,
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
    "OpenSearchBadResponseError",
    "OpenSearchConfig",
    "OpenSearchError",
    "OpenSearchHttpError",
    "OpenSearchRequestError",
    "OpenSearchResponseError",
    "OpenSearchTransportError",
    "OpenSearchWriteDeniedError",
    "ScanLimits",
    "SigmaAdapter",
    "VelociraptorAdapter",
    "VelociraptorBadResponseError",
    "VelociraptorError",
    "VelociraptorTransportError",
    "WazuhAgent",
    "WazuhBadResponseError",
    "WazuhConfig",
    "WazuhError",
    "WazuhHttpError",
    "WazuhRequestError",
    "WazuhResponseError",
    "WazuhTransportError",
    "WazuhWriteDeniedError",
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
    "wazuh_config_from_env",
]
