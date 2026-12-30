"""Corpus STIX de ATT&CK y ATLAS con versiones FIJADAS y verificación de
checksum (extensión de ``report.mitre``, que trae el mapa de keywords v0.1
pero no el corpus canónico).

Denegar por defecto: un corpus cuyo sha256 no coincide con el fijado en
``mamori.core.knowledge`` no es el corpus que este framework audita — se
rechaza (``MitreDataChecksum``) en vez de mapear contra datos no
verificados. Sin corpus cargado, el informe no verifica correspondencia
alguna y todo sale como «sin mapear».

Parseo: ``json`` sobre las formas STIX mínimas (``type``, ``name``,
``external_references``, ``x_mitre_deprecated``); se ignoran campos
desconocidos y se toleran ausentes, así que un bundle heterogéneo de
26 875 objetos no exige structs tipados por tipo de objeto.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mamori.core.knowledge import KnowledgeKind, knowledge_manifest
from mamori.report.mitre import MitreEntry, technique_map

# ---------------------------------------------------------------------------
# Errores de carga (denegar por defecto en cada paso)
# ---------------------------------------------------------------------------


class MitreDataError(Exception):
    """Error de carga del corpus: fichero ausente, checksum o bundle ilegible."""


class MitreDataMissing(MitreDataError):
    """El fichero del corpus no existe (``data/mitre/`` sin aprovisionar)."""


class MitreDataChecksum(MitreDataError):
    """El sha256 no coincide con el fijado: corpus corrupto o de otra
    versión (no es el que este framework audita)."""


class MitreDataBad(MitreDataError):
    """No es un bundle STIX legible (JSON inválido, sin ``objects``)."""


# ---------------------------------------------------------------------------
# Modelo del corpus verificado
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Technique:
    """Técnica del corpus verificado: id canónico, nombre y deprecación."""

    id: str
    name: str
    deprecated: bool


@dataclass(frozen=True)
class MitreCorpus:
    """Corpus cargado y verificado por checksum: clase, versión fijada e
    índice de técnicas (solo ``attack-pattern`` con external_id de su fuente)."""

    kind: KnowledgeKind
    version: str
    techniques: list[Technique]


@dataclass(frozen=True)
class MitreCorpusSet:
    """Par de corpora para el informe: cada uno opcional (disponibilidad
    parcial: ATT&CK sí y ATLAS no, por ejemplo)."""

    attack: MitreCorpus | None
    atlas: MitreCorpus | None


#: «sin mapear»: sin correspondencia verificada (denegar por defecto).
UNMAPPED = "sin mapear"

#: Origen de las correspondencias por keyword (inferencia del modelo).
ORIGIN_INFERRED = "inferencia"

#: Origen de las correspondencias por etiqueta de regla Sigma.
ORIGIN_RULE = "regla sigma"


@dataclass(frozen=True)
class VerifiedMatch:
    """Correspondencia verificada: keyword cuyo id existe en el corpus fijado
    y no está deprecada. El nombre es el canónico del corpus (corrige los
    nombres obsoletos del mapa v0.1, p. ej. T1003.002)."""

    keyword: str
    technique_id: str
    name: str
    source: str
    """Fuente del corpus: "ATT&CK" o "ATLAS"."""

    version: str
    """Versión fijada del corpus que verificó la correspondencia."""

    origin: str
    """Origen: "regla sigma" (etiqueta attack.* de una regla) o "inferencia"
    (keyword del modelo sobre el texto del hallazgo). Una técnica inferida
    por el modelo se marca como inferencia: nunca se presenta como una
    correspondencia de regla."""


# ---------------------------------------------------------------------------
# Carga y verificación
# ---------------------------------------------------------------------------


def _source_name_of(kind: KnowledgeKind) -> str:
    """``source_name`` de las external_references del corpus pedido."""
    if kind is KnowledgeKind.ATTACK:
        return "mitre-attack"
    return "mitre-atlas"


def _corpus_ext_id(obj: dict[str, Any], source: str) -> str | None:
    """external_id del corpus en las referencias externas de ``obj`` (None si
    no las tiene o ninguna coincide con la fuente)."""
    refs = obj.get("external_references")
    if not isinstance(refs, list):
        return None
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        if (ref.get("source_name") or "") == source:
            ext = ref.get("external_id") or ""
            if ext:
                return str(ext)
    return None


def corpus_load(kind: KnowledgeKind, path: str, expected_sha256: str) -> MitreCorpus:
    """Lee el bundle STIX de ``path``, verifica su sha256 contra
    ``expected_sha256`` y construye el índice de técnicas.

    Denegar por defecto: fichero ausente → ``MitreDataMissing``; checksum que
    no verifica → ``MitreDataChecksum``; JSON ilegible → ``MitreDataBad``.
    """
    p = Path(path)
    if not p.exists():
        raise MitreDataMissing("fichero del corpus ausente (aprovisiona data/mitre/)")
    raw = p.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected_sha256:
        raise MitreDataChecksum(
            "sha256 no coincide con la versión fijada (corpus corrupto o de otra versión)"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MitreDataBad("el corpus no son bytes UTF-8") from exc
    try:
        bundle = json.loads(text)
    except json.JSONDecodeError as exc:
        raise MitreDataBad("el corpus no es un bundle STIX legible") from exc
    if not isinstance(bundle, dict):
        raise MitreDataBad("el corpus no es un bundle STIX legible")
    objects = bundle.get("objects")
    if objects is None:
        objects = []
    if not isinstance(objects, list):
        raise MitreDataBad("el corpus no es un bundle STIX legible")

    source = _source_name_of(kind)
    version = knowledge_manifest(kind).version
    techniques: list[Technique] = []
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if (obj.get("type") or "") != "attack-pattern":
            continue
        ext_id = _corpus_ext_id(obj, source)
        if ext_id is None:
            continue
        techniques.append(
            Technique(
                id=ext_id,
                name=obj.get("name") or "",
                deprecated=bool(obj.get("x_mitre_deprecated") or False),
            )
        )
    return MitreCorpus(kind=kind, version=version, techniques=techniques)


def corpus_default(kind: KnowledgeKind) -> MitreCorpus:
    """Carga el corpus con su ruta y sha256 fijados (manifest de ``mamori.core``)."""
    m = knowledge_manifest(kind)
    return corpus_load(kind, m.path, m.sha256)


def corpus_lookup(corpus: MitreCorpus, technique_id: str) -> Technique | None:
    """Busca una técnica por id en el corpus (None si no existe)."""
    for t in corpus.techniques:
        if t.id == technique_id:
            return t
    return None


# ---------------------------------------------------------------------------
# Mapa ATLAS (keywords → técnica; ids verificados contra v2026.12)
# ---------------------------------------------------------------------------


def atlas_technique_map() -> list[MitreEntry]:
    """Mapa ATLAS v0.1: keywords → técnica (mismo espíritu que
    ``technique_map()`` de ATT&CK: tabla pura de keywords).

    Los ids están verificados contra el bundle real de ATLAS v2026.12 (p. ej.
    AML.T0051 "LLM Prompt Injection", AML.T0054 "LLM Jailbreak"); el nombre de
    la tabla es ilustrativo — el informe renderiza el nombre canónico del
    corpus. AML.T0108 ("AI Agent") se omite a propósito: su keyword sería
    demasiado amplia y ruidosa para un hallazgo.
    """
    return [
        MitreEntry("prompt injection", "AML.T0051", "LLM Prompt Injection"),
        MitreEntry("jailbreak", "AML.T0054", "LLM Jailbreak"),
        MitreEntry("rag poisoning", "AML.T0070", "RAG Poisoning"),
        MitreEntry("tool poisoning", "AML.T0110", "AI Agent Tool Poisoning"),
        MitreEntry("context poisoning", "AML.T0080", "AI Agent Context Poisoning"),
        MitreEntry("training data poisoning", "AML.T0020", "Training Data Poisoning"),
        MitreEntry("model poisoning", "AML.T0147", "Poison AI Model"),
        MitreEntry("adversarial example", "AML.T0043", "Craft Adversarial Data"),
        MitreEntry("escape to host", "AML.T0105", "Escape to Host"),
        MitreEntry("obfuscation", "AML.T0123", "Obfuscated Files or Information"),
        MitreEntry("agent configuration", "AML.T0081", "Modify AI Agent Configuration"),
        MitreEntry("monitoring tampering", "AML.T0154", "Tamper with AI Agent Monitoring"),
        MitreEntry("agent activation", "AML.T0157", "AI Agent Activation"),
    ]


# ---------------------------------------------------------------------------
# Mapeo verificado contra el corpus fijado
# ---------------------------------------------------------------------------


def map_verified(text: str, corpus: MitreCorpusSet | None) -> list[VerifiedMatch]:
    """Mapea ``text`` contra los corpora cargados: keywords ATT&CK → corpus
    attack, keywords ATLAS → corpus atlas.

    Una coincidencia solo se verifica si la técnica existe en el corpus fijado
    y no está deprecada; si no, no cuenta (denegar por defecto). Sin corpus,
    nada se verifica: lista vacía y el informe renderiza «sin mapear».
    """
    out: list[VerifiedMatch] = []
    if corpus is None:
        return out
    text_lower = text.lower()
    if corpus.attack is not None:
        c = corpus.attack
        for entry in technique_map():
            if entry.keyword in text_lower:
                t = corpus_lookup(c, entry.technique_id)
                if t is not None and not t.deprecated:
                    out.append(
                        VerifiedMatch(
                            keyword=entry.keyword,
                            technique_id=t.id,
                            name=t.name,
                            source="ATT&CK",
                            version=c.version,
                            origin=ORIGIN_INFERRED,
                        )
                    )
    if corpus.atlas is not None:
        c = corpus.atlas
        for entry in atlas_technique_map():
            if entry.keyword in text_lower:
                t = corpus_lookup(c, entry.technique_id)
                if t is not None and not t.deprecated:
                    out.append(
                        VerifiedMatch(
                            keyword=entry.keyword,
                            technique_id=t.id,
                            name=t.name,
                            source="ATLAS",
                            version=c.version,
                            origin=ORIGIN_INFERRED,
                        )
                    )
    return out


# ---------------------------------------------------------------------------
# Mapeo desde etiquetas attack.* de reglas Sigma
# ---------------------------------------------------------------------------


def sigma_rule_tags(doc: Any) -> list[str]:
    """Extrae la lista ``tags`` de una regla Sigma ya parseada (yaml).

    Denegar por defecto: regla ilegible, sin ``tags`` o con ``tags`` que no
    sea lista de escalares → lista vacía (sin etiquetas no hay mapeo, nunca
    se inventa).
    """
    out: list[str] = []
    if not isinstance(doc, dict):
        return out
    tags = doc.get("tags")
    if not isinstance(tags, list):
        return out
    for item in tags:
        if isinstance(item, str) and item:
            out.append(item)
    return out


def normalize_attack_tag(tag: str) -> str | None:
    """Normaliza una etiqueta Sigma al id canónico de técnica:
    ``attack.t1003.002`` → ``T1003.002``.

    Sólo etiquetas de TÉCNICA: prefijo ``attack.t`` seguido de dígito. Las
    tácticas (``attack.credential-access``) y cualquier otra forma no son
    técnicas: None (denegar por defecto).
    """
    lower = tag.lower()
    # Prefijo "attack.t" (8 chars) + al menos un dígito.
    if len(lower) <= 8 or not lower.startswith("attack.t"):
        return None
    # El carácter tras "attack.t" debe ser un dígito (una técnica, no una
    # táctica ni otra palabra que empiece por "t").
    if not lower[8].isdigit():
        return None
    return "T" + lower[8:]


def map_sigma_tags(tags: list[str], corpus: MitreCorpusSet | None) -> list[VerifiedMatch]:
    """Mapea las etiquetas ``attack.*`` de una regla Sigma contra el corpus
    ATT&CK fijado: el mapeo MITRE sale de las etiquetas de las reglas, no de
    la inferencia del modelo.

    Cada etiqueta se verifica contra el corpus: sólo si la técnica existe y
    no está deprecada cuenta (denegar por defecto: nunca se inventa una
    técnica). Sin corpus, lista vacía.
    """
    out: list[VerifiedMatch] = []
    if corpus is None or corpus.attack is None:
        return out
    attack = corpus.attack
    for tag in tags:
        tid = normalize_attack_tag(tag)
        if tid is None:
            continue
        t = corpus_lookup(attack, tid)
        if t is not None and not t.deprecated:
            out.append(
                VerifiedMatch(
                    keyword=tag,
                    technique_id=t.id,
                    name=t.name,
                    source="ATT&CK",
                    version=attack.version,
                    origin=ORIGIN_RULE,
                )
            )
    return out