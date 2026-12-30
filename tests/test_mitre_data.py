"""Tests del corpus STIX verificado: checksum, índice de técnicas, mapeo
verificado (keywords e etiquetas ``attack.*``) y la sección «Mapeo MITRE» del
informe. Sin red: corpus de prueba en disco temporal.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from mamori.core.case_graph import CaseGraph
from mamori.core.knowledge import (
    ATLAS_SHA256,
    ATLAS_VERSION,
    ATTACK_SHA256,
    ATTACK_VERSION,
    KnowledgeKind,
    knowledge_manifest,
)
from mamori.report.generator import ReportGenerator, corpus_header
from mamori.report.mitre import TECHNIQUE_MAP, technique_map
from mamori.report.mitre_data import (
    ORIGIN_INFERRED,
    ORIGIN_RULE,
    UNMAPPED,
    MitreCorpus,
    MitreCorpusSet,
    MitreDataBad,
    MitreDataChecksum,
    MitreDataMissing,
    Technique,
    atlas_technique_map,
    corpus_load,
    corpus_lookup,
    map_sigma_tags,
    map_verified,
    normalize_attack_tag,
    sigma_rule_tags,
)

# ---------------------------------------------------------------------------
# Ayudas
# ---------------------------------------------------------------------------


def _bundle(objects: list) -> str:
    return json.dumps({"type": "bundle", "id": "bundle--test", "objects": objects})


def _attack_pattern(ext_id: str, name: str, deprecated: bool = False) -> dict:
    return {
        "type": "attack-pattern",
        "name": name,
        "external_references": [
            {"source_name": "mitre-attack", "external_id": ext_id},
        ],
        "x_mitre_deprecated": deprecated,
    }


def _write_bundle(tmp_path, text: str) -> str:
    p = tmp_path / "corpus.json"
    p.write_text(text, encoding="utf-8")
    return str(p)


def _digest(path: str) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _fake_corpus_set() -> MitreCorpusSet:
    return MitreCorpusSet(
        attack=MitreCorpus(
            kind=KnowledgeKind.ATTACK,
            version=ATTACK_VERSION,
            techniques=[
                Technique("T1003", "OS Credential Dumping", False),
                Technique("T1003.002", "OS Credential Dumping", False),
                Technique("T1547", "Boot or Logon Autostart Execution (obsolete)", True),
            ],
        ),
        atlas=MitreCorpus(
            kind=KnowledgeKind.ATLAS,
            version=ATLAS_VERSION,
            techniques=[Technique("AML.T0051", "LLM Prompt Injection", False)],
        ),
    )


# ---------------------------------------------------------------------------
# Manifest y mapa de keywords
# ---------------------------------------------------------------------------


def test_manifest_fija_versiones_y_checksums():
    m = knowledge_manifest(KnowledgeKind.ATTACK)
    assert m.version == "v20.2"
    assert m.sha256 == ATTACK_SHA256
    assert m.path == "data/mitre/enterprise-attack.json"
    a = knowledge_manifest(KnowledgeKind.ATLAS)
    assert a.version == "v2026.12"
    assert a.sha256 == ATLAS_SHA256


def test_technique_map_se_deriva_de_la_tabla_v01():
    entries = technique_map()
    assert len(entries) == len(TECHNIQUE_MAP)
    for e in entries:
        src = TECHNIQUE_MAP[e.keyword]
        assert e.technique_id == src["technique_id"]
        assert e.name == src["name"]


def test_atlas_map_ids_verificados():
    ids = {e.technique_id for e in atlas_technique_map()}
    assert "AML.T0051" in ids  # LLM Prompt Injection
    assert "AML.T0054" in ids  # LLM Jailbreak
    assert "AML.T0108" not in ids  # demasiado amplia: se omite a propósito


# ---------------------------------------------------------------------------
# corpus_load: denegar por defecto en cada paso
# ---------------------------------------------------------------------------


def test_corpus_load_fichero_ausente(tmp_path):
    with pytest.raises(MitreDataMissing):
        corpus_load(KnowledgeKind.ATTACK, str(tmp_path / "no-existe.json"), ATTACK_SHA256)


def test_corpus_load_checksum_no_coincide(tmp_path):
    path = _write_bundle(tmp_path, _bundle([_attack_pattern("T1003", "x")]))
    with pytest.raises(MitreDataChecksum):
        corpus_load(KnowledgeKind.ATTACK, path, "0" * 64)


def test_corpus_load_json_ilegible(tmp_path):
    path = _write_bundle(tmp_path, "{ esto no es json")
    with pytest.raises(MitreDataBad):
        corpus_load(KnowledgeKind.ATTACK, path, _digest(path))


def test_corpus_load_bytes_no_utf8(tmp_path):
    raw = b"\xff\xfe\x00no-utf8"
    p = tmp_path / "corpus.json"
    p.write_bytes(raw)
    with pytest.raises(MitreDataBad):
        corpus_load(KnowledgeKind.ATTACK, str(p), hashlib.sha256(raw).hexdigest())


def test_corpus_load_raiz_no_es_objeto(tmp_path):
    path = _write_bundle(tmp_path, "[1, 2, 3]")
    digest = _digest(path)
    with pytest.raises(MitreDataBad):
        corpus_load(KnowledgeKind.ATTACK, path, digest)


def test_corpus_load_objects_ausentes_es_vacio(tmp_path):
    path = _write_bundle(tmp_path, json.dumps({"type": "bundle"}))
    digest = _digest(path)
    corpus = corpus_load(KnowledgeKind.ATTACK, path, digest)
    assert corpus.techniques == []
    assert corpus.version == ATTACK_VERSION


def test_corpus_load_indexa_solo_attack_patterns_de_su_fuente(tmp_path):
    objects = [
        _attack_pattern("T1003", "OS Credential Dumping"),
        _attack_pattern("T1547", "Boot or Logon Autostart Execution", deprecated=True),
        {
            "type": "attack-pattern",
            "name": "de otra fuente",
            "external_references": [{"source_name": "mitre-atlas", "external_id": "AML.T0051"}],
        },
        {"type": "indicator", "name": "no cuenta"},
    ]
    path = _write_bundle(tmp_path, _bundle(objects))
    digest = _digest(path)
    corpus = corpus_load(KnowledgeKind.ATTACK, path, digest)
    assert [t.id for t in corpus.techniques] == ["T1003", "T1547"]
    assert corpus.techniques[1].deprecated
    assert corpus_lookup(corpus, "T1003").name == "OS Credential Dumping"
    assert corpus_lookup(corpus, "T9999") is None


# ---------------------------------------------------------------------------
# map_verified: sólo cuenta lo verificado contra el corpus fijado
# ---------------------------------------------------------------------------


def test_map_verified_sin_corpus_da_vacio():
    assert map_verified("lsass dump", None) == []


def test_map_verified_verifica_keyword_contra_corpus():
    matches = map_verified("el host hizo lsass dump", _fake_corpus_set())
    assert len(matches) == 1
    m = matches[0]
    assert m.technique_id == "T1003"
    assert m.name == "OS Credential Dumping"  # nombre canónico del corpus
    assert m.source == "ATT&CK"
    assert m.version == ATTACK_VERSION
    assert m.origin == ORIGIN_INFERRED


def test_map_verified_excluye_deprecadas_e_inexistentes():
    # "registry run keys" → T1547 (deprecada en el corpus de prueba): no cuenta.
    assert map_verified("registry run keys", _fake_corpus_set()) == []
    # "pass the hash" → T1550.002 (no existe en el corpus): no cuenta.
    assert map_verified("pass the hash", _fake_corpus_set()) == []


def test_map_verified_atlas():
    matches = map_verified("prompt injection contra el agente", _fake_corpus_set())
    assert any(m.source == "ATLAS" and m.technique_id == "AML.T0051" for m in matches)


# ---------------------------------------------------------------------------
# Etiquetas attack.* de reglas Sigma
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tag,expected",
    [
        ("attack.t1003.002", "T1003.002"),
        ("attack.t1003", "T1003"),
        ("ATTACK.T1547", "T1547"),
        ("attack.credential-access", None),  # táctica, no técnica
        ("attack.tactic", None),  # tras "attack.t" no hay dígito
        ("attack.foo", None),
        ("t1003", None),  # sin prefijo
        ("attack.", None),
        ("", None),
    ],
)
def test_normalize_attack_tag(tag, expected):
    assert normalize_attack_tag(tag) == expected


def test_map_sigma_tags_solo_verificadas():
    corpus = _fake_corpus_set()
    tags = ["attack.t1003.002", "attack.t1547", "attack.t9999", "attack.credential-access"]
    matches = map_sigma_tags(tags, corpus)
    assert len(matches) == 1
    m = matches[0]
    assert m.technique_id == "T1003.002"
    assert m.name == "OS Credential Dumping"  # nombre canónico, no el de la tabla
    assert m.origin == ORIGIN_RULE
    assert m.version == ATTACK_VERSION


def test_map_sigma_tags_sin_corpus_o_sin_attack():
    assert map_sigma_tags(["attack.t1003"], None) == []
    assert map_sigma_tags(["attack.t1003"], MitreCorpusSet(attack=None, atlas=None)) == []


def test_sigma_rule_tags_deny_por_defecto():
    assert sigma_rule_tags(None) == []
    assert sigma_rule_tags("texto suelto") == []
    assert sigma_rule_tags({"title": "x"}) == []
    assert sigma_rule_tags({"tags": "no-lista"}) == []
    assert sigma_rule_tags({"tags": ["attack.t1003", "", 42, None]}) == ["attack.t1003"]


# ---------------------------------------------------------------------------
# Informe: sección «Mapeo MITRE» y encabezado de corpus
# ---------------------------------------------------------------------------


def _graph_con_hallazgo(tmp_path) -> CaseGraph:
    graph = CaseGraph(str(tmp_path / "informe.db"))
    graph.create_case("MAM-9001", "dump de credenciales", ["host:host-01"])
    graph.add_node("alert", {"rule": "lsass dump"}, agent="watch")
    graph.add_node("alert", {"rule": "nada que mapear"}, agent="watch")
    return graph


def test_informe_sin_corpus_todo_sin_mapear(tmp_path):
    graph = _graph_con_hallazgo(tmp_path)
    report = ReportGenerator().generate("MAM-9001", graph)
    assert "## Mapeo MITRE" in report
    assert "Corpus MITRE no cargado" in report
    assert report.count("→ sin mapear") == 2


def test_informe_con_corpus_verifica(tmp_path):
    graph = _graph_con_hallazgo(tmp_path)
    report = ReportGenerator().generate("MAM-9001", graph, corpus=_fake_corpus_set())
    assert "ATT&CK v20.2 + ATLAS v2026.12 (verificados por checksum)" in report
    assert "**T1003** OS Credential Dumping (ATT&CK v20.2 — inferencia) (keyword «lsass»)" in report
    assert UNMAPPED in report  # el segundo hallazgo no mapea


def test_corpus_header_ramas():
    assert "no cargado" in corpus_header(None)
    both = _fake_corpus_set()
    assert "ATT&CK v20.2 + ATLAS v2026.12" in corpus_header(both)
    solo_attack = MitreCorpusSet(attack=both.attack, atlas=None)
    assert "ATLAS no disponible" in corpus_header(solo_attack)
    solo_atlas = MitreCorpusSet(attack=None, atlas=both.atlas)
    assert "ATT&CK no disponible" in corpus_header(solo_atlas)
    assert "no disponible" in corpus_header(MitreCorpusSet(attack=None, atlas=None))