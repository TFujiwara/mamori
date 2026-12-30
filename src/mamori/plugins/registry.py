"""Registro de plugins firmados: escáner y cargador (v1.0).

El registro es el único camino para cargar plugins de terceros. Reglas:

- **Denegar por defecto:** sin clave del operador nada se verifica y todo se
  rechaza. Un plugin no firmado, firmado con otra clave o con el código
  alterado respecto al manifiesto no se carga.
- **Verificar antes de importar:** el módulo sólo se importa después de que
  firma y hash pasen. El código de un plugin rechazado nunca se ejecuta.
- **Sin fugas de ruta:** el módulo declarado en el manifiesto debe residir
  dentro del directorio del plugin (nada de ``../../`` señalando hacia fuera).

Uso típico::

    registry = PluginRegistry(key=os.environ["MAMORI_PLUGIN_KEY"].encode())
    scan = registry.load([Path("/opt/mamori-plugins/edr")])
    adapter_cls = scan.loaded[0].adapter_class
"""

from __future__ import annotations

import importlib.util
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mamori.plugins.signing import PluginManifest, module_sha256, verify_signature


@dataclass(frozen=True)
class PluginInfo:
    """Plugin verificado y cargado."""

    manifest: PluginManifest
    path: Path
    adapter_class: Any


@dataclass
class PluginRejection:
    """Plugin rechazado, con el porqué (trazabilidad para el operador)."""

    path: Path
    reasons: list[str] = field(default_factory=list)


@dataclass
class PluginScan:
    """Resultado de un escaneo: cargados y rechazos."""

    loaded: list[PluginInfo] = field(default_factory=list)
    rejected: list[PluginRejection] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.rejected


class PluginRegistry:
    """Carga plugins sólo tras verificar su firma con la clave del operador."""

    def __init__(self, key: bytes | str | None = None):
        self.key = key.encode("utf-8") if isinstance(key, str) else key

    def scan(self, plugin_dirs: list[Path]) -> PluginScan:
        """Verifica cada directorio SIN importar nada. Devuelve el escaneo."""
        scan = PluginScan()
        for plugin_dir in plugin_dirs:
            info = self._scan_one(plugin_dir, scan, load=False)
            if info is not None:
                scan.loaded.append(info)
        return scan

    def load(self, plugin_dirs: list[Path]) -> PluginScan:
        """Verifica y, sólo lo verificado, importa y resuelve la clase."""
        scan = PluginScan()
        for plugin_dir in plugin_dirs:
            info = self._scan_one(plugin_dir, scan, load=True)
            if info is not None:
                scan.loaded.append(info)
        return scan

    # ── interno ──────────────────────────────────────────────────────────────

    def _scan_one(self, plugin_dir: Path, scan: PluginScan, *, load: bool) -> PluginInfo | None:
        plugin_dir = Path(plugin_dir)
        if self.key is None:
            scan.rejected.append(
                PluginRejection(
                    plugin_dir,
                    [
                        "sin clave del operador: ningún plugin puede verificarse (denegar por defecto)"
                    ],
                )
            )
            return None

        ok, reasons = verify_signature(plugin_dir, self.key)
        if not ok:
            scan.rejected.append(PluginRejection(plugin_dir, reasons))
            return None

        # Verificación superada: ahora sí, y sólo ahora, se importa el módulo.
        manifest = PluginManifest.from_json(
            (plugin_dir / "plugin.json").read_text(encoding="utf-8")
        )
        module_path = _resolve_module(plugin_dir, manifest)
        if module_path is None:
            # El módulo está fuera del directorio: ruta hostil pese a la firma.
            scan.rejected.append(
                PluginRejection(plugin_dir, ["el módulo declarado sale del directorio del plugin"])
            )
            return None

        if not load:
            # Escaneo puro: verificado, sin efectos.
            return PluginInfo(manifest=manifest, path=plugin_dir, adapter_class=None)

        adapter_class = _import_adapter(plugin_dir, manifest)
        if adapter_class is None:
            scan.rejected.append(
                PluginRejection(plugin_dir, ["el módulo no expone la clase declarada"])
            )
            return None
        return PluginInfo(manifest=manifest, path=plugin_dir, adapter_class=adapter_class)


def _resolve_module(plugin_dir: Path, manifest: PluginManifest) -> Path | None:
    """Resuelve el módulo dentro del directorio del plugin o None."""
    candidate = (plugin_dir / manifest.module).resolve()
    base = plugin_dir.resolve()
    if not candidate.is_relative_to(base):
        return None
    return candidate


def _import_adapter(plugin_dir: Path, manifest: PluginManifest):
    """Importa el módulo verificado y devuelve la clase declarada."""
    module_path = plugin_dir / manifest.module
    # Nombre de módulo único y no importable por nombre: evita colisiones y
    # que el loader lo cachee bajo un nombre global.
    spec_name = f"mamori_plugin_{manifest.name}_{module_sha256(module_path)[:12]}"
    spec = importlib.util.spec_from_file_location(spec_name, module_path)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # sólo módulos ya verificados por firma+hash
    cls = getattr(module, manifest.class_name, None)
    return cls if isinstance(cls, type) else None


def default_plugin_dirs() -> list[Path]:
    """Directorios de plugins por defecto: ``MAMORI_PLUGIN_DIR`` (opcional).

    Denegar por defecto: sin variable configurada no hay directorios y un
    escaneo vacío no carga nada.
    """
    configured = os.environ.get("MAMORI_PLUGIN_DIR", "")
    if not configured:
        return []
    return [Path(p) for p in configured.split(os.pathsep) if p]


# Reexport para conveniencia de importación.
__all__ = [
    "PluginInfo",
    "PluginManifest",
    "PluginRegistry",
    "PluginRejection",
    "PluginScan",
    "default_plugin_dirs",
]
