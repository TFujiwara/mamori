"""Tests de plugins firmados (v1.0).

Cubre el contrato completo: firma, verificación, carga y denegar por defecto
en cada paso (sin clave, sin manifiesto, sin firma, firma de otra clave,
código alterado, módulo fuera del directorio).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mamori.plugins import (
    PluginManifest,
    PluginRegistry,
    default_plugin_dirs,
    module_sha256,
    sign_plugin,
    verify_signature,
)

KEY = "clave-del-operador"
OTHER_KEY = "otra-clave"

ADAPTER_SOURCE = '''
"""Adaptador de ejemplo (plugin firmado)."""

CALLS = []


class ExampleAdapter:
    """Adaptador de prueba: registra llamadas, no toca nada real."""

    action_type = "isolate_host"

    @property
    def reversible(self) -> bool:
        return True

    def execute(self, target, params=None):
        CALLS.append(("execute", target))
        return {"result": "dry-run"}

    def reverse(self, target, params=None):
        CALLS.append(("reverse", target))
        return {"result": "reverted"}
'''


def _make_plugin(tmp_path: Path, name: str = "edr-plugin") -> Path:
    """Construye un plugin válido en el directorio dado."""
    plugin_dir = tmp_path / name
    plugin_dir.mkdir()
    (plugin_dir / "adapter.py").write_text(ADAPTER_SOURCE, encoding="utf-8")
    manifest = PluginManifest(
        name=name,
        version="1.0.0",
        module="adapter.py",
        class_name="ExampleAdapter",
        module_sha256=module_sha256(plugin_dir / "adapter.py"),
        description="Plugin de prueba",
    )
    (plugin_dir / "plugin.json").write_text(manifest.to_json(), encoding="utf-8")
    return plugin_dir


def _rewrite_manifest(plugin_dir: Path, **overrides) -> None:
    """Reescribe el manifiesto (para simular tampering del metadato)."""
    path = plugin_dir / "plugin.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data.update(overrides)
    path.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")


# ── Firma y verificación ─────────────────────────────────────────────────────


class TestSigning:
    def test_sign_and_verify(self, tmp_path):
        plugin_dir = _make_plugin(tmp_path)
        sig = sign_plugin(plugin_dir, KEY)
        assert sig.is_file()
        ok, reasons = verify_signature(plugin_dir, KEY)
        assert ok
        assert reasons == []

    def test_unsigned_plugin_rejected(self, tmp_path):
        plugin_dir = _make_plugin(tmp_path)
        ok, reasons = verify_signature(plugin_dir, KEY)
        assert not ok
        assert any("firma" in r for r in reasons)

    def test_wrong_key_rejected(self, tmp_path):
        plugin_dir = _make_plugin(tmp_path)
        sign_plugin(plugin_dir, KEY)
        ok, reasons = verify_signature(plugin_dir, OTHER_KEY)
        assert not ok
        assert any("firma inválida" in r for r in reasons)

    def test_tampered_code_rejected(self, tmp_path):
        plugin_dir = _make_plugin(tmp_path)
        sign_plugin(plugin_dir, KEY)
        # El código cambia después de firmado: el hash ya no coincide.
        (plugin_dir / "adapter.py").write_text(
            ADAPTER_SOURCE + "\n# código inyectado tras la firma\n", encoding="utf-8"
        )
        ok, reasons = verify_signature(plugin_dir, KEY)
        assert not ok
        assert any("hash" in r for r in reasons)

    def test_tampered_manifest_rejected(self, tmp_path):
        plugin_dir = _make_plugin(tmp_path)
        sign_plugin(plugin_dir, KEY)
        _rewrite_manifest(plugin_dir, version="9.9.9")  # metadato alterado
        ok, reasons = verify_signature(plugin_dir, KEY)
        assert not ok
        assert any("firma inválida" in r for r in reasons)

    def test_missing_manifest_rejected(self, tmp_path):
        plugin_dir = tmp_path / "vacío"
        plugin_dir.mkdir()
        ok, reasons = verify_signature(plugin_dir, KEY)
        assert not ok
        assert any("manifiesto" in r for r in reasons)

    def test_malformed_manifest_rejected(self, tmp_path):
        plugin_dir = tmp_path / "roto"
        plugin_dir.mkdir()
        (plugin_dir / "plugin.json").write_text("{no-json", encoding="utf-8")
        ok, _reasons = verify_signature(plugin_dir, KEY)
        assert not ok

    def test_unknown_manifest_field_rejected(self, tmp_path):
        plugin_dir = tmp_path / "extra"
        plugin_dir.mkdir()
        manifest = PluginManifest(
            name="x", version="1.0.0", module="m.py", class_name="C", module_sha256="abc"
        )
        data = json.loads(manifest.to_json())
        data["campo_desconocido"] = "valor"
        (plugin_dir / "plugin.json").write_text(json.dumps(data), encoding="utf-8")
        with pytest.raises(ValueError, match="desconocidos"):
            PluginManifest.from_json(json.dumps(data))


# ── Registro: carga y denegar por defecto ────────────────────────────────────


class TestRegistry:
    def test_load_verified_plugin(self, tmp_path):
        plugin_dir = _make_plugin(tmp_path)
        sign_plugin(plugin_dir, KEY)
        registry = PluginRegistry(KEY)
        scan = registry.load([plugin_dir])
        assert scan.ok
        info = scan.loaded[0]
        assert info.manifest.name == "edr-plugin"
        # La clase está resuelta y es instanciable: el plugin carga de verdad.
        adapter = info.adapter_class()
        assert adapter.execute("host-01") == {"result": "dry-run"}

    def test_no_key_rejects_everything(self, tmp_path):
        plugin_dir = _make_plugin(tmp_path)
        sign_plugin(plugin_dir, KEY)
        registry = PluginRegistry(None)  # sin clave del operador
        scan = registry.load([plugin_dir])
        assert not scan.ok
        assert not scan.loaded
        assert any("clave" in r for r in scan.rejected[0].reasons)

    def test_unsigned_plugin_not_imported(self, tmp_path):
        """El código de un plugin rechazado nunca se ejecuta."""
        plugin_dir = _make_plugin(tmp_path)
        marker = plugin_dir / "adapter.py"
        marker.write_text(
            "raise RuntimeError('EL PLUGIN NO DEBERÍA EJECUTARSE')\n" + ADAPTER_SOURCE,
            encoding="utf-8",
        )
        # Manifiesto con el hash del código actual (firma válida) pero sin
        # firmar: se rechaza por falta de firma antes de importar.
        manifest = PluginManifest(
            name="malo", version="1.0.0", module="adapter.py",
            class_name="ExampleAdapter",
            module_sha256=module_sha256(marker),
        )
        (plugin_dir / "plugin.json").write_text(manifest.to_json(), encoding="utf-8")
        registry = PluginRegistry(KEY)
        scan = registry.load([plugin_dir])  # no debe lanzar RuntimeError
        assert not scan.ok
        assert not scan.loaded

    def test_module_outside_plugin_dir_rejected(self, tmp_path):
        plugin_dir = _make_plugin(tmp_path)
        # Manifiesto que apunta fuera del directorio, pero firmado con la clave:
        # la firma valida y el rechazo debe venir del control de ruta.
        outside = tmp_path / "fuera.py"
        outside.write_text(ADAPTER_SOURCE, encoding="utf-8")
        manifest = PluginManifest(
            name="huidizo", version="1.0.0", module="../fuera.py",
            class_name="ExampleAdapter",
            module_sha256=module_sha256(outside),
        )
        (plugin_dir / "plugin.json").write_text(manifest.to_json(), encoding="utf-8")
        sign_plugin(plugin_dir, KEY)  # firma válida: módulo existe y hash coincide
        ok, _ = verify_signature(plugin_dir, KEY)
        assert ok  # la firma pasa…
        registry = PluginRegistry(KEY)
        scan = registry.load([plugin_dir])
        # …pero el registro exige que el módulo viva dentro del plugin.
        assert not scan.ok
        assert any("sale del directorio" in r for r in scan.rejected[0].reasons)

    def test_scan_does_not_import(self, tmp_path):
        """scan() verifica sin efectos: el módulo no se importa."""
        plugin_dir = _make_plugin(tmp_path)
        sign_plugin(plugin_dir, KEY)
        registry = PluginRegistry(KEY)
        scan = registry.scan([plugin_dir])
        assert scan.ok
        assert scan.loaded[0].adapter_class is None  # verificado, no importado

    def test_class_missing_in_module_rejected(self, tmp_path):
        plugin_dir = _make_plugin(tmp_path)
        _rewrite_manifest(plugin_dir, class_name="NoExiste")
        sign_plugin(plugin_dir, KEY)
        registry = PluginRegistry(KEY)
        scan = registry.load([plugin_dir])
        assert not scan.ok
        assert any("clase" in r for r in scan.rejected[0].reasons)

    def test_multiple_plugins_partial(self, tmp_path):
        good = _make_plugin(tmp_path, "bueno")
        bad = _make_plugin(tmp_path, "malo")
        sign_plugin(good, KEY)
        sign_plugin(bad, "clave-equivocada")
        registry = PluginRegistry(KEY)
        scan = registry.load([good, bad])
        assert len(scan.loaded) == 1
        assert len(scan.rejected) == 1

    def test_default_plugin_dirs_denies_by_default(self, monkeypatch):
        monkeypatch.delenv("MAMORI_PLUGIN_DIR", raising=False)
        assert default_plugin_dirs() == []
        monkeypatch.setenv("MAMORI_PLUGIN_DIR", "/a:/b")
        assert default_plugin_dirs() == [Path("/a"), Path("/b")]
