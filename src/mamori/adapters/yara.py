"""Adaptador YARA — segundo tipo de regla junto a Sigma, con la misma
tubería: borrador, prueba y aprobación humana. Nada se activa solo.

Espejo Python de ``adapters/yara.blood``. El motor YARA real (binding
YARA, capa Live fuera del repo) es responsabilidad del operador — como el
transporte gRPC de Velociraptor. Sin capa de motor provista no hay camino:
denegar por defecto.

- ``validate_yara_rule``: validación estructural pura (sin regex, como la
  guarda VQL): palabra clave ``rule``, nombre, llaves balanceadas y sección
  ``condition:``.
- ``propose_yara_rule``: antes de proponer una regla YARA se prueba contra
  un corpus de ficheros legítimos del entorno; si salta en alguno, NO llega
  a la bandeja (``YaraFalsePositive``).
- ``scan_params_ok``: tope de CPU y de tiempo obligatorio en los params de
  un escaneo de endpoint (acción de nivel 2).
- Escanear con YARA en endpoints es una acción de nivel 2 (registro de
  ``mamori.core``: ``yara_scan``, con aprobación y alcance limitado a un
  host o grupo del caso). Leer resultados de un escaneo ya hecho sigue
  siendo nivel 0: leer no toca el endpoint — los resultados son dato, no
  pasan por la puerta de aprobación.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Protocol


class YaraError(Exception):
    """Error del adaptador YARA (tipados: denegar por defecto)."""


class YaraBadRule(YaraError):
    """La regla no es YARA válido (validación estructural)."""


class YaraEngineError(YaraError):
    """Fallo del motor (capa de pruebas/escaneo del operador)."""


class YaraFalsePositive(YaraError):
    """La regla salta en un fichero legítimo del corpus de prueba: falso
    positivo — la regla no llega a la bandeja."""


@dataclass(frozen=True)
class LegitFile:
    """Fichero legítimo del corpus de prueba previa: nombre y contenido."""

    name: str
    content: str


@dataclass(frozen=True)
class ScanLimits:
    """Tope de CPU y de tiempo de un escaneo de endpoint (nivel 2).

    Los topes vienen en los params de la acción; ``default_scan_limits`` es
    el máximo permitido: un escaneo pide topes propios, jamás los del
    framework.
    """

    max_cpu_seconds: int
    max_time_seconds: int


def default_scan_limits() -> ScanLimits:
    """Topes por defecto (el marco máximo): 5 min de CPU, 10 min de wall
    clock."""
    return ScanLimits(max_cpu_seconds=300, max_time_seconds=600)


class YaraEngine(Protocol):
    """Motor YARA del operador (capa Live): prueba una regla contra ficheros
    y devuelve los nombres de los que salta.

    Quien porta el motor real (binding YARA, capa Live fuera del repo)
    provee esta capa; los tests proveen ``FixedYaraEngine``. Un fallo del
    motor lanza ``YaraEngineError``: denegar por defecto — un fallo del
    motor nunca es un éxito silencioso.
    """

    def scan(self, rule: str, files: list[LegitFile]) -> list[str]:
        """Prueba ``rule`` contra ``files``; devuelve el nombre de los
        ficheros que saltan (vacío = la regla no salta en ninguno)."""
        ...


class FixedYaraEngine:
    """Capa de pruebas determinista: devuelve un conjunto fijo de disparos."""

    def __init__(self, hits: list[str]):
        self._hits = list(hits)

    def scan(self, rule: str, files: list[LegitFile]) -> list[str]:
        return list(self._hits)


def validate_yara_rule(text: str) -> list[str]:
    """Devuelve la lista de problemas de la regla YARA en ``text``; vacía
    significa estructuralmente válida.

    Denegar por defecto: cualquier forma ilegible es problema (no una lista
    vacía que alguien pudiera interpretar como válida).

    Chequeos: empieza por ``rule``, nombre no vacío, llaves balanceadas y
    sección ``condition:`` (YARA la exige). Los comentarios no se toleran
    delante: el borrador sale limpio del redactor.
    """
    problems: list[str] = []
    trimmed = text.lstrip()
    if not trimmed.startswith("rule"):
        problems.append("la regla no empieza con la palabra clave 'rule'")
    else:
        # Nombre: tras "rule", no vacío y no "{" inmediato.
        rest = trimmed[4:].lstrip()
        if not rest or rest.startswith("{"):
            problems.append("falta el nombre de la regla")
    # Llaves balanceadas: cada "{" abre una, cada "}" cierra.
    opens = text.count("{")
    closes = text.count("}")
    if opens != closes:
        problems.append("las llaves no están balanceadas")
    if opens == 0:
        problems.append("la regla no tiene cuerpo")
    # condition: es obligatorio en YARA.
    if "condition:" not in text:
        problems.append("falta la sección 'condition:'")
    return problems


def propose_yara_rule(draft: str, legit: list[LegitFile], engine: YaraEngine) -> str:
    """Prueba una regla YARA borrador y la deja propuesta si pasa las dos
    puertas:

    1. Validación estructural (denegar por defecto: ``YaraBadRule``).
    2. Prueba contra el corpus de ficheros legítimos del entorno: si salta
       en alguno, NO llega a la bandeja (``YaraFalsePositive``). Un borrador
       que salta en legítimos es ruido, no una propuesta.

    Lo que llega a la bandeja es un borrador para revisión humana: nada se
    activa solo (el despliegue de reglas no existe en este adaptador).
    """
    problems = validate_yara_rule(draft)
    if problems:
        raise YaraBadRule("; ".join(problems))
    hits = engine.scan(draft, legit)
    if hits:
        raise YaraFalsePositive(
            f"la regla salta en ficheros legítimos ({', '.join(hits)}): "
            "no llega a la bandeja"
        )
    return draft


def scan_params_ok(params: str) -> bool:
    """¿Los params del escaneo llevan tope de CPU y de tiempo explícitos,
    positivos y dentro del marco máximo?

    Denegar por defecto: params ilegibles, ausentes, cero o por encima de
    ``default_scan_limits`` son ``False``. Un escaneo de endpoint pide
    topes propios; el tope del framework es el máximo, nunca el valor por
    defecto en silencio.
    """
    try:
        decoded = json.loads(params)
    except json.JSONDecodeError:
        return False
    if not isinstance(decoded, dict):
        return False
    cpu = decoded.get("max_cpu_seconds")
    wall = decoded.get("max_time_seconds")
    # Enteros estrictamente positivos (``bool`` no es un número aquí).
    if not isinstance(cpu, int) or isinstance(cpu, bool) or cpu <= 0:
        return False
    if not isinstance(wall, int) or isinstance(wall, bool) or wall <= 0:
        return False
    lim = default_scan_limits()
    return cpu <= lim.max_cpu_seconds and wall <= lim.max_time_seconds