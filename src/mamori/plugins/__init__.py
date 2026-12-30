"""Plugins firmados de Mamori (v1.0).

Terceros aportan adaptadores como plugins: directorios con ``plugin.json``
(manifiesto con el SHA-256 del módulo), ``plugin.sig`` (firma HMAC-SHA256 del
manifiesto con la clave del operador) y el módulo del adaptador.

El registro carga un plugin sólo tras verificar firma y hash; denegar por
defecto en cada paso. Ver ``docs/writing-an-adapter.md`` para publicar uno.
"""

from mamori.plugins.registry import (
    PluginInfo,
    PluginRegistry,
    PluginRejection,
    PluginScan,
    default_plugin_dirs,
)
from mamori.plugins.signing import (
    MANIFEST_FILENAME,
    SIGNATURE_FILENAME,
    PluginManifest,
    module_sha256,
    sign_plugin,
    verify_signature,
)

__all__ = [
    "MANIFEST_FILENAME",
    "SIGNATURE_FILENAME",
    "PluginInfo",
    "PluginManifest",
    "PluginRegistry",
    "PluginRejection",
    "PluginScan",
    "default_plugin_dirs",
    "module_sha256",
    "sign_plugin",
    "verify_signature",
]
