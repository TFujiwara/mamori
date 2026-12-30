"""Emulación de adversario en el laboratorio aislado.

Diseño: "Una herramienta externa (Atomic Red Team, Caldera o una herramienta
agéntica como ARTEX, instalada como dependencia aparte) ejecuta técnicas
ATT&CK concretas y registra qué lanzó y cuándo". El arsenal ofensivo NO vive
en este repositorio (principio 6): aquí está el contrato (`EmulatorBackend`)
y un emulador sintético de referencia que registra lanzamientos y genera
telemetría sintética para el bucle completo sin herramientas externas.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable


@dataclass(frozen=True)
class Technique:
    """Una técnica ATT&CK a emular, con pistas de detección opcionales."""

    technique_id: str  # p. ej. "T1003.002"
    name: str
    # Campos de telemetría que la técnica deja (p. ej. {"Image|endswith": ...}).
    # El redactor de plantilla los usa para proponer reglas; vacío = sin pistas.
    detection_hints: dict[str, str] = field(default_factory=dict)


@dataclass
class TechniqueExecution:
    """Registro de qué se lanzó y cuándo (trazabilidad de la emulación)."""

    technique: Technique
    host: str
    started_at: float
    telemetry: list[dict[str, Any]] = field(default_factory=list)


@runtime_checkable
class EmulatorBackend(Protocol):
    """Contrato de un backend de emulación (ART, Caldera, ARTEX, sintético)."""

    def run(self, technique: Technique, host: str) -> TechniqueExecution: ...


class SyntheticEmulator:
    """Backend de referencia: emulación sintética sin herramientas externas.

    `traces` mapea technique_id → eventos de telemetría que la técnica deja.
    Una técnica ausente del mapa (o con lista vacía) no deja rastro: es un
    hueco de visibilidad honesto que la matriz debe reflejar.
    """

    def __init__(self, traces: dict[str, list[dict[str, Any]]] | None = None):
        self.traces: dict[str, list[dict[str, Any]]] = traces or {}
        self.executions: list[TechniqueExecution] = []  # qué se lanzó y cuándo

    def run(self, technique: Technique, host: str = "lab-host") -> TechniqueExecution:
        telemetry = [dict(event) for event in self.traces.get(technique.technique_id, [])]
        execution = TechniqueExecution(
            technique=technique,
            host=host,
            started_at=time.time(),
            telemetry=telemetry,
        )
        self.executions.append(execution)
        return execution
