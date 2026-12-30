"""Firma y verificación de plugins (v1.0: plugins firmados).

Contrato de un plugin de Mamori: un directorio que contiene

- ``plugin.json``   — manifiesto: nombre, versión, módulo, clase y el
  SHA-256 del código del módulo.
- ``plugin.sig``    — firma HMAC-SHA256 del JSON canónico del manifiesto,
  sellada con la clave del operador.
- ``adapter.py``    — el módulo con la clase del adaptador.

La clave del operador es la ancla de confianza: un plugin sólo se carga si su
módulo coincide con el hash del manifiesto y la firma valida con ESA clave.
Denegar por defecto: sin clave, sin manifiesto o con cualquier discrepancia,
el plugin se rechaza y su código NO se importa nunca.

El manifiesto se serializa de forma canónica (claves ordenadas, sin espacios)
antes de firmar, para que la firma sea determinista.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import asdict, dataclass
from pathlib import Path

MANIFEST_FILENAME = "plugin.json"
SIGNATURE_FILENAME = "plugin.sig"


@dataclass(frozen=True)
class PluginManifest:
    """Metadatos de un plugin. ``module_sha256`` sella el código del módulo."""

    name: str
    version: str
    module: str  # nombre del fichero del adaptador, relativo al directorio
    class_name: str
    module_sha256: str
    description: str = ""

    def to_json(self) -> str:
        """JSON canónico (el que se firma): claves ordenadas, sin espacios."""
        return json.dumps(asdict(self), sort_keys=True, ensure_ascii=False, separators=(",", ":"))

    @classmethod
    def from_json(cls, text: str) -> PluginManifest:
        data = json.loads(text)
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"campos desconocidos en el manifiesto: {sorted(unknown)}")
        return cls(
            name=str(data["name"]),
            version=str(data["version"]),
            module=str(data["module"]),
            class_name=str(data["class_name"]),
            module_sha256=str(data["module_sha256"]),
            description=str(data.get("description", "")),
        )


def _hmac(key: bytes, payload: str) -> str:
    return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def module_sha256(module_path: Path) -> str:
    return hashlib.sha256(module_path.read_bytes()).hexdigest()


def sign_plugin(plugin_dir: Path, key: bytes | str) -> Path:
    """Firma el plugin en ``plugin_dir`` y escribe ``plugin.sig``.

    El manifiesto ``plugin.json`` debe existir ya (el autor lo construye con el
    hash real del módulo). Devuelve la ruta de la firma escrita.
    """
    if isinstance(key, str):
        key = key.encode("utf-8")
    manifest_path = plugin_dir / MANIFEST_FILENAME
    manifest = PluginManifest.from_json(manifest_path.read_text(encoding="utf-8"))
    sig = _hmac(key, manifest.to_json())
    sig_path = plugin_dir / SIGNATURE_FILENAME
    sig_path.write_text(sig + "\n", encoding="utf-8")
    return sig_path


def verify_signature(plugin_dir: Path, key: bytes | str) -> tuple[bool, list[str]]:
    """Comprueba firma y hash del módulo. Devuelve (ok, razones del fallo).

    Denegar por defecto en cada paso: sin manifiesto, sin firma, clave
    incorrecta, módulo que no coincide con el hash sellado.
    """
    if isinstance(key, str):
        key = key.encode("utf-8")
    reasons: list[str] = []

    manifest_path = plugin_dir / MANIFEST_FILENAME
    sig_path = plugin_dir / SIGNATURE_FILENAME
    if not manifest_path.is_file():
        return False, [f"falta el manifiesto {MANIFEST_FILENAME}"]
    if not sig_path.is_file():
        return False, [f"falta la firma {SIGNATURE_FILENAME}"]

    try:
        manifest = PluginManifest.from_json(manifest_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as e:
        return False, [f"manifiesto ilegible: {e}"]

    expected = _hmac(key, manifest.to_json())
    actual = sig_path.read_text(encoding="utf-8").strip()
    if not hmac.compare_digest(expected, actual):
        reasons.append("firma inválida: el plugin no fue sellado con la clave del operador")

    module_path = plugin_dir / manifest.module
    if not module_path.is_file():
        reasons.append(f"el módulo declarado no existe: {manifest.module}")
    else:
        digest = module_sha256(module_path)
        if not hmac.compare_digest(digest, manifest.module_sha256):
            reasons.append(
                f"el código del módulo no coincide con el hash sellado "
                f"(esperado {manifest.module_sha256[:12]}…, real {digest[:12]}…)"
            )
    return (not reasons), reasons
