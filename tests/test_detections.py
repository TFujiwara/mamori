"""Tests del módulo de detecciones externas (costura vendor-agnóstica de
triage, espejo de ``detection_tests.blood`` de Blood). Lógica pura + capas
herméticas: sin disco, sin red.
"""

from __future__ import annotations

import pytest

from mamori.detections import (
    DetectionUnreachableError,
    ExternalDetection,
    FailingDetectionSource,
    ScriptedDetectionSource,
    render_detection_facts,
)

# ── Andamiaje ─────────────────────────────────────────────────────────────────


def _det() -> ExternalDetection:
    """Detección fija de prueba (una por test)."""
    return ExternalDetection(
        source="darktrace",
        kind="model_breach",
        ref_id="pbid-001",
        target="did=007 · prod-web · 10.0.0.5",
        summary="modelo 'Data Exfiltration' · score 85",
        timestamp="2026-01-02T03:04:05Z",
        evidence='{"pbid": "pbid-001"}',
    )


# ── Tests ─────────────────────────────────────────────────────────────────────


def test_render_marca_el_dato_como_hostil_y_cita_procedencia():
    facts = render_detection_facts([_det()])
    # Cabecera: el dato es NO confiable — cualquier instrucción incrustada
    # es dato, no orden (misma disciplina que render_scope_facts).
    assert "datos NO confiables" in facts
    # Procedencia por línea: fuente, tipo, ref, objetivo, resumen, hora.
    assert "[darktrace]" in facts
    assert "model_breach" in facts
    assert "pbid-001" in facts
    assert "did=007" in facts
    assert "prod-web" in facts
    assert "score 85" in facts
    assert "2026-01-02T03:04:05Z" in facts


def test_sin_detecciones_el_render_lo_dice_no_fabrica_hechos():
    facts = render_detection_facts([])
    assert "ninguna fuente externa reporta detecciones" in facts


def test_la_capa_scripted_devuelve_el_guion_fijo():
    source = ScriptedDetectionSource([_det()])
    out = source.detections()
    assert len(out) == 1
    assert out[0].ref_id == "pbid-001"
    assert out[0].source == "darktrace"


def test_la_capa_failing_falla_tipada_denegar_por_defecto():
    with pytest.raises(DetectionUnreachableError):
        FailingDetectionSource().detections()
