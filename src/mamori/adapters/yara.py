"""Adaptador YARA — segundo tipo de regla junto a Sigma, con la misma
tubería: borrador, prueba y aprobación humana. Nada se activa solo.

Espejo Python de ``adapters/yara.blood``. El motor YARA real vive en el
repo: ``LiveYaraEngine`` porta el CLI oficial de YARA como subprocess
(materializa regla + corpus en un directorio temporal privado, parsea
«regla ruta» con disciplina de dato hostil y deniega tipado) — espejo de la
capa ``YaraEngine.Live`` de Blood. Sin motor provisto no hay camino:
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
import os
import shutil
import subprocess
import tempfile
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
    """Motor YARA (capa Live): prueba una regla contra ficheros y devuelve
    los nombres de los que salta.

    El motor real del repo es ``LiveYaraEngine`` (CLI oficial de YARA); los
    tests proveen ``FixedYaraEngine``. Un fallo del motor lanza
    ``YaraEngineError``: denegar por defecto — un fallo del motor nunca es
    un éxito silencioso.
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


def _first_ws(s: str) -> int:
    """Índice del primer espacio en blanco (espacio o tabulación) en ``s``;
    ``len(s)`` si no hay ninguno (manual, sin regex — la misma disciplina
    que las guardas)."""
    for i, ch in enumerate(s):
        if ch in (" ", "\t"):
            return i
    return len(s)


def _safe_leaf(name: str) -> bool:
    """¿``name`` es un nombre de fichero utilizable en el corpus (no vacío,
    sin separadores, sin traversal)? Denegar por defecto: cualquier forma
    insegura es ``False``."""
    if not name:
        return False
    if "/" in name or "\\" in name:
        return False
    return ".." not in name


def _write(path: str, content: str) -> None:
    """Escribe ``content`` en ``path`` (el fallo de E/S lo traduce el
    caller con su mensaje tipado)."""
    with open(path, "w", encoding="utf8") as fh:
        fh.write(content)


def _parse_matches(output: str, files: list[LegitFile]) -> list[str]:
    """Parsea la salida del motor: una línea por disparo, «<regla> <ruta>»
    (el CLI imprime el nombre de la regla seguido de la ruta del fichero que
    saltó). Disciplina de dato hostil: línea ilegible o ruta fuera del corpus
    son error del motor, nunca resultados parciales. Los aciertos vuelven en
    orden de corpus (determinista)."""
    bases: list[str] = []
    for line in output.splitlines():
        trimmed = line.strip()
        if not trimmed:
            continue
        cut = _first_ws(trimmed)
        if cut >= len(trimmed):
            raise YaraEngineError(
                "línea de salida del motor ilegible (se espera «regla ruta»)"
            )
        path = trimmed[cut + 1 :].strip()
        # Base (último separador «/» o «\\»): el motor imprimió la ruta
        # completa del fichero materializado.
        base = path[max(path.rfind("/"), path.rfind("\\")) + 1 :]
        bases.append(base)
    # Una ruta fuera del corpus: el motor reportó algo que no le pedimos
    # escanear — denegar.
    names = {f.name for f in files}
    for b in bases:
        if b not in names:
            raise YaraEngineError(f"el motor reportó una ruta fuera del corpus: {b}")
    # Orden de corpus, determinista.
    hits: list[str] = []
    for f in files:
        for b in bases:
            if f.name == b:
                hits.append(f.name)
    return hits


class LiveYaraEngine:
    """Motor Live (espejo de ``YaraEngine.Live`` de Blood): materializa la
    regla y el corpus legítimo en un directorio temporal privado y lanza el
    binario oficial (``yara RULES FILE|DIR``). El CLI imprime «<regla>
    <ruta>» por disparo; exit 0 = escaneo completado (con o sin disparos),
    ≠0 = error. Disciplina de dato hostil: salida ilegible o nombre inseguro
    son error del motor, nunca disparos fingidos.

    Implementa el ``Protocol`` ``YaraEngine``: ``propose_yara_rule`` lo
    consume sin saber qué motor hay debajo.
    """

    def __init__(self, binary: str = "yara", timeout_seconds: int = 60) -> None:
        self.binary = binary
        self.timeout_seconds = timeout_seconds

    @classmethod
    def from_env(cls) -> LiveYaraEngine:
        """Carga desde el entorno: ``MAMORI_YARA_BIN`` sobresale el binario."""
        return cls(binary=os.environ.get("MAMORI_YARA_BIN") or "yara")

    def scan(self, rule: str, files: list[LegitFile]) -> list[str]:
        # Corpus vacío: nada que probar (la regla no puede saltar en nada).
        if not files:
            return []
        # Nombres utilizables: denegar por defecto (sin separadores, sin
        # traversal) y sin duplicados (una colisión probaría el fichero
        # equivocado).
        for f in files:
            if not _safe_leaf(f.name):
                raise YaraEngineError(
                    f"nombre de fichero legítimo inseguro: {f.name}"
                )
        seen: set[str] = set()
        for f in files:
            if f.name in seen:
                raise YaraEngineError(f"nombres duplicados en el corpus: {f.name}")
            seen.add(f.name)
        # Directorio temporal privado: mkdtemp pone un sufijo del CSPRNG del
        # SO con O_EXCL (un atacante no puede pre-crear la ruta; una colisión
        # reintenta o falla, nunca sigue el camino del atacante).
        try:
            work = tempfile.mkdtemp(prefix="mamori-yara-")
        except OSError:
            raise YaraEngineError(
                "no se pudo crear el directorio temporal del corpus"
            ) from None
        try:
            rule_path = os.path.join(work, "rule.yar")
            data_dir = os.path.join(work, "data")
            try:
                os.mkdir(data_dir)
            except OSError:
                raise YaraEngineError(
                    "no se pudo crear el directorio del corpus"
                ) from None
            try:
                _write(rule_path, rule)
            except OSError:
                raise YaraEngineError("no se pudo materializar la regla") from None
            for f in files:
                try:
                    _write(os.path.join(data_dir, f.name), f.content)
                except OSError:
                    raise YaraEngineError(
                        "no se pudo materializar el corpus"
                    ) from None
            # Escaneo: yara RULES DIR — el directorio escanea todos sus
            # ficheros (no recursivo; la regla vive fuera de data/).
            try:
                proc = subprocess.run(
                    [self.binary, rule_path, data_dir],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_seconds,
                )
            except FileNotFoundError:
                raise YaraEngineError(
                    "el binario de YARA no se pudo ejecutar"
                ) from None
            except subprocess.TimeoutExpired:
                raise YaraEngineError(
                    "el escaneo superó el tope de tiempo"
                ) from None
            if proc.returncode != 0:
                stderr = proc.stderr or "sin detalle"
                raise YaraEngineError(f"el motor YARA falló: {stderr}")
            return _parse_matches(proc.stdout, files)
        finally:
            # Limpieza best-effort: un directorio que no muere es problema
            # del SO, no un fallo del escaneo.
            shutil.rmtree(work, ignore_errors=True)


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