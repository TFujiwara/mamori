"""Corpus de conocimiento ATT&CK y ATLAS: versiones FIJADAS y procedencia.

Versiones elegidas el 30-dic-2026 contra las releases oficiales:

- ATT&CK v20.2 — tag ``ATT&CK-v20.2``, ``enterprise-attack.json``
- ATLAS v2026.12 — tag ``v2026.12``, ``stix-atlas.json`` (bundle STIX, en
  vez del YAML nativo: un solo parser STIX para ambos datasets)

El loader de ``mamori.report.mitre_data`` verifica el checksum contra estos
valores antes de parsear: denegar por defecto — un corpus que no coincide
con el publicado no es el corpus que este framework audita.

Los datos NO viven en git (``.git`` mediría ~58 MB; sin LFS no es viable):
se aprovisionan en ``data/mitre/`` (gitignored) y se verifican con el sha256
fijado aquí. Ver ``mamori.report.corpus_load``.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

#: Versión del corpus ATT&CK (enterprise).
ATTACK_VERSION = "v20.2"

#: URL de release del bundle STIX de ATT&CK.
ATTACK_URL = (
    "https://github.com/mitre-attack/attack-stix-data"
    "/releases/download/v20.2/enterprise-attack.json"
)

#: sha256 del enterprise-attack.json v20.2 (verificado contra el digest
#: publicado por GitHub al aprovisionar el dato).
ATTACK_SHA256 = "3c1241303e9bac247574e1754c37cb0c21358b322fa95e6475c454c279b0a577"

#: Versión del corpus ATLAS.
ATLAS_VERSION = "v2026.12"

#: URL de release del bundle STIX de ATLAS.
ATLAS_URL = (
    "https://github.com/mitre-atlas/atlas-data"
    "/releases/download/v2026.12/stix-atlas.json"
)

#: sha256 del stix-atlas.json v2026.12.
ATLAS_SHA256 = "5cf9f7ba4f24b0c32ca3f71c81caf814cc5b38f98ce5b35cea9e4c83d492a7e3"

#: Ruta por defecto del bundle enterprise (relativa al directorio de
#: trabajo; ``data/mitre/`` está gitignored).
ATTACK_PATH = "data/mitre/enterprise-attack.json"

#: Ruta por defecto del bundle ATLAS.
ATLAS_PATH = "data/mitre/stix-atlas.json"


class KnowledgeKind(Enum):
    """Qué corpus se carga: ATT&CK (enterprise) o ATLAS."""

    ATTACK = "attack"
    """ATT&CK enterprise (técnicas ``T####``)."""

    ATLAS = "atlas"
    """ATLAS (técnicas ``AML.T####``)."""


@dataclass(frozen=True)
class KnowledgeManifest:
    """Procedencia de un corpus: versión, URL, sha256 fijado y ruta."""

    version: str
    url: str
    sha256: str
    path: str


def knowledge_manifest(kind: KnowledgeKind) -> KnowledgeManifest:
    """Devuelve (versión, url, sha256, ruta) del corpus pedido."""
    if kind is KnowledgeKind.ATTACK:
        return KnowledgeManifest(ATTACK_VERSION, ATTACK_URL, ATTACK_SHA256, ATTACK_PATH)
    return KnowledgeManifest(ATLAS_VERSION, ATLAS_URL, ATLAS_SHA256, ATLAS_PATH)