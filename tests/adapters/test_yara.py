"""Tests del adaptador YARA (v1.0), espejo de ``adapters/yara_tests.blood``:
validación estructural, prueba previa contra el corpus legítimo y topes del
escaneo de endpoint.

``FixedYaraEngine``: determinista, sin motor real; ``LiveYaraEngine`` (el
motor del repo — el CLI oficial de YARA como subprocess) se prueba con su
parseo y sus denegaciones tipadas, igual que ``yara_tests.blood``.
"""

from __future__ import annotations

import pytest

from mamori.adapters.yara import (
    FixedYaraEngine,
    LegitFile,
    LiveYaraEngine,
    YaraBadRule,
    YaraEngineError,
    YaraFalsePositive,
    _parse_matches,
    _safe_leaf,
    default_scan_limits,
    propose_yara_rule,
    scan_params_ok,
    validate_yara_rule,
)

#: Regla YARA estructuralmente válida.
YARA_VALID_RULE = (
    'rule mamori_test {\nstrings:\n  $$s = "mimikatz"\ncondition:\n  $$s at 0\n}\n'
)


def test_validacion_estructural_acepta_la_valida_y_rechaza_la_ilegible():
    assert validate_yara_rule(YARA_VALID_RULE) == []
    # Sin palabra clave rule.
    assert validate_yara_rule('strings:\n  $$s = "x"\ncondition:\n  $$s\n') != []
    # Sin nombre de regla.
    assert validate_yara_rule("rule {\ncondition:\n  true\n}\n") != []
    # Llaves desbalanceadas.
    assert validate_yara_rule("rule x {\ncondition:\n  true\n") != []
    # Sin condition: (YARA la exige).
    assert validate_yara_rule('rule x {\nstrings:\n  $$s = "y"\n}\n') != []
    # Vacía.
    assert validate_yara_rule("") != []


def test_propose_rechaza_la_regla_ilegible_denegar_por_defecto():
    engine = FixedYaraEngine([])
    with pytest.raises(YaraBadRule):
        propose_yara_rule("esto no es yara", [], engine)


def test_la_regla_llega_a_bandeja_si_no_salta_en_los_legitimos():
    legit = [
        LegitFile(name="notepad.exe", content="binario legítimo"),
        LegitFile(name="script.sh", content="#!/bin/sh\necho legítimo"),
    ]
    proposed = propose_yara_rule(YARA_VALID_RULE, legit, FixedYaraEngine([]))
    # Llega a la bandeja: borrador para revisión humana (nada se activa
    # solo — el despliegue no existe en este adaptador).
    assert proposed == YARA_VALID_RULE


def test_si_salta_en_un_legitimo_no_llega_a_bandeja():
    legit = [LegitFile(name="notepad.exe", content="legítimo")]
    with pytest.raises(YaraFalsePositive):
        propose_yara_rule(
            YARA_VALID_RULE, legit, FixedYaraEngine(["notepad.exe"])
        )


def test_scan_params_ok_exige_topes_explicitos_dentro_del_marco():
    # Con topes propios dentro del marco (300s CPU / 600s wall): ok.
    assert scan_params_ok('{"max_cpu_seconds": 60, "max_time_seconds": 120}')
    # Sin topes: denegar por defecto.
    assert not scan_params_ok('{"reason": "verificar"}')
    assert not scan_params_ok("{}")
    # Cero: denegar por defecto.
    assert not scan_params_ok('{"max_cpu_seconds": 0, "max_time_seconds": 0}')
    # Por encima del marco máximo: denegar por defecto.
    assert not scan_params_ok('{"max_cpu_seconds": 301, "max_time_seconds": 600}')
    assert not scan_params_ok('{"max_cpu_seconds": 300, "max_time_seconds": 601}')
    # Solo uno de los dos topes: denegar por defecto.
    assert not scan_params_ok('{"max_cpu_seconds": 60}')
    # Params ilegibles: denegar por defecto.
    assert not scan_params_ok("no-es-json")
    assert not scan_params_ok("[1,2,3]")
    # Números que no son enteros estrictos: denegar por defecto.
    assert not scan_params_ok('{"max_cpu_seconds": 60.5, "max_time_seconds": 120}')
    assert not scan_params_ok('{"max_cpu_seconds": true, "max_time_seconds": 120}')


def test_topes_por_defecto_son_el_marco_maximo():
    lim = default_scan_limits()
    assert lim.max_cpu_seconds == 300
    assert lim.max_time_seconds == 600


def test_registro_de_acciones_incluye_yara_scan_como_nivel_2():
    """Escanear endpoints es nivel 2: el registro explícito lo incluye con
    su inversa (cancelar) y objetivo host."""
    from mamori.core.action import get_action_spec, is_reversible

    spec = get_action_spec("yara_scan")
    assert spec is not None
    assert spec.inverse_type == "yara_scan_cancel"
    assert spec.target_type == "host"
    assert is_reversible("yara_scan")
    assert is_reversible("yara_scan_cancel")


# ── Motor Live (CLI oficial de YARA, espejo de yara_tests.blood) ────────────


def test_parse_matches_casa_los_ficheros_del_corpus():
    legit = [LegitFile(name="a.txt", content="x"), LegitFile(name="b.txt", content="y")]
    # El motor imprime «<regla> <ruta completa>»; el parseo devuelve nombres
    # de corpus, en orden de corpus (determinista).
    hits = _parse_matches(
        "mamori_test /tmp/mamori-yara-1/data/a.txt\n"
        "mamori_test /tmp/mamori-yara-1/data/b.txt\n",
        legit,
    )
    assert hits == ["a.txt", "b.txt"]


def test_parse_matches_sin_disparos_devuelve_vacio():
    legit = [LegitFile(name="a.txt", content="x")]
    assert _parse_matches("", legit) == []


def test_parse_matches_deniega_linea_ilegible():
    legit = [LegitFile(name="a.txt", content="x")]
    with pytest.raises(YaraEngineError, match="ilegible"):
        _parse_matches("sin_ruta\n", legit)


def test_parse_matches_deniega_ruta_fuera_del_corpus():
    legit = [LegitFile(name="a.txt", content="x")]
    with pytest.raises(YaraEngineError, match="fuera del corpus"):
        _parse_matches("mamori_test /tmp/otro/cualquiera\n", legit)


def test_safe_leaf_rechaza_traversal_y_separadores():
    assert not _safe_leaf("")
    assert not _safe_leaf("a/b")
    assert not _safe_leaf("a\\b")
    assert not _safe_leaf("../etc/passwd")
    assert not _safe_leaf("..")
    assert _safe_leaf("a.txt")
    assert _safe_leaf("script.sh")


def test_live_corpus_vacio_no_toca_el_motor():
    # Corpus vacío: sin materialización ni spawn — denegar por defecto no
    # significa fallar cuando no hay nada que probar.
    engine = LiveYaraEngine(binary="mamori-binario-que-no-existe")
    assert engine.scan(YARA_VALID_RULE, []) == []


def test_live_rechaza_corpus_con_nombres_duplicados():
    # Una colisión probaría el fichero equivocado: denegar antes de
    # materializar.
    engine = LiveYaraEngine(binary="yara")
    legit = [LegitFile(name="a.txt", content="x"), LegitFile(name="a.txt", content="y")]
    with pytest.raises(YaraEngineError, match="duplicados"):
        engine.scan(YARA_VALID_RULE, legit)


def test_live_binario_ausente_deniega_tipado():
    engine = LiveYaraEngine(binary="mamori-binario-que-no-existe")
    legit = [LegitFile(name="a.txt", content="x")]
    with pytest.raises(YaraEngineError, match="no se pudo ejecutar"):
        engine.scan(YARA_VALID_RULE, legit)