"""Sesión purple: el bucle completo en el laboratorio aislado.

Fases (documento de diseño, "Modo purple team"):

0. **Aislamiento** — salvaguarda de arranque: sin aislamiento demostrado no
   se ejecuta nada (``LabIsolationError``).
1. **Emulación** — cada técnica se lanza y se registra qué se lanzó y cuándo.
2. **Detección** — el buscador base intenta encontrar rastros; lo que no
   encuentra es un hueco de visibilidad.
3. **Ingeniería** — por cada hueco, el redactor propone un borrador Sigma
   (``status: test``); nunca se despliega nada (revisión humana).
4. **Validación** — re-emulación con la regla activa: debe alertar, y el
   entorno limpio (línea base sin ataque) no debe generar falsos positivos.
5. **Informe** — matriz de cobertura Markdown.

El modo purple vive fuera del núcleo: el núcleo no lo importa nunca.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from mamori.adapters.sigma import SigmaAdapter
from mamori.purple.coverage import CoverageMatrix, ProposedRule
from mamori.purple.detection import DetectionBackend, rule_matches
from mamori.purple.drafting import RuleDrafter
from mamori.purple.emulator import EmulatorBackend, Technique
from mamori.purple.isolation import LabProbe, check_lab_isolation


class LabIsolationError(Exception):
    """El laboratorio no demostró aislamiento: el purple se niega a arrancar."""


@dataclass
class PurpleReport:
    """Resultado de la sesión: matriz + markdown + diagnóstico."""

    matrix: CoverageMatrix
    markdown: str
    isolation_reasons: list[str]
    emulated: int
    gaps_found: int
    rules_proposed: int
    validated: int


class PurpleSession:
    """Ejecuta el bucle purple sobre un laboratorio ya demostrado aislado."""

    def __init__(
        self,
        emulator: EmulatorBackend,
        detector: DetectionBackend,
        drafter: RuleDrafter,
        sigma: SigmaAdapter,
        lab_probes: list[LabProbe],
        *,
        probe_fn: Callable[[str], bool] | None = None,
        lab_host: str = "lab-host",
        clean_baseline: list[dict[str, Any]] | None = None,
    ):
        self.emulator = emulator
        self.detector = detector
        self.drafter = drafter
        self.sigma = sigma
        self.lab_probes = lab_probes
        self.probe_fn = probe_fn
        self.lab_host = lab_host
        # Telemetría del entorno SIN ataque: la regla validada no debe alertar aquí.
        self.clean_baseline: list[dict[str, Any]] = clean_baseline or []

    def run(self, techniques: list[Technique]) -> PurpleReport:
        matrix = CoverageMatrix()

        # ── Fase 0: salvaguarda de aislamiento ────────────────────────────────
        isolation = check_lab_isolation(self.lab_probes, self.probe_fn)
        if not isolation.isolated:
            raise LabIsolationError(
                "el modo purple se niega a arrancar: " + "; ".join(isolation.reasons)
            )

        # ── Fase 1: emulación (qué se lanzó y cuándo) ────────────────────────
        executions = {}
        for technique in techniques:
            execution = self.emulator.run(technique, self.lab_host)
            executions[technique.technique_id] = execution
            matrix.record_execution(technique.technique_id, technique.name)

        # ── Fase 2: detección base → huecos de visibilidad ───────────────────
        for technique in techniques:
            telemetry = executions[technique.technique_id].telemetry
            detected = self.detector.search(technique, telemetry)
            matrix.record_detection(technique.technique_id, detected)

        # ── Fase 3: ingeniería de detección sobre los huecos ─────────────────
        drafted: list[tuple[Technique, dict[str, Any]]] = []
        by_id = {t.technique_id: t for t in techniques}
        for gap in matrix.gaps():
            technique = by_id[gap.technique_id]
            telemetry = executions[gap.technique_id].telemetry
            rule = self.drafter.draft(technique, telemetry)
            if rule is None:
                gap.notes.append("sin borrador posible (sin pistas o respuesta inválida)")
                continue
            # Salvaguarda: el borrador debe ser válido y salir como test.
            if self.sigma.validate(rule) or rule.get("status") != "test":
                gap.notes.append("borrador rechazado (inválido o no 'test')")
                continue
            # La tubería v1.0: el borrador sale tipado (sigma|yara); el runner
            # purple redacta Sigma, por eso el tipo es "sigma".
            matrix.record_rule(gap.technique_id, ProposedRule(rule_type="sigma", doc=rule))
            drafted.append((technique, rule))

        # ── Fase 4: validación (re-emulación + control de falsos positivos) ──
        for technique, rule in drafted:
            reexecution = self.emulator.run(technique, self.lab_host)
            alerts = rule_matches(rule, reexecution.telemetry)
            false_positive = rule_matches(rule, self.clean_baseline)
            if false_positive:
                matrix.record_validation(
                    technique.technique_id,
                    False,
                    note="falso positivo sobre el entorno limpio: no validada",
                )
            else:
                matrix.record_validation(
                    technique.technique_id,
                    alerts,
                    note="" if alerts else "la regla no alertó en la re-emulación",
                )

        # Técnicas cubiertas por la detección base ya están cubiertas.
        for row in matrix.rows.values():
            if row.detected and row.rule is None:
                row.validated = True

        return PurpleReport(
            matrix=matrix,
            markdown=matrix.to_markdown(),
            isolation_reasons=isolation.reasons,
            emulated=len(techniques),
            gaps_found=len(matrix.gaps()),
            rules_proposed=len(drafted),
            validated=sum(1 for r in matrix.rows.values() if r.validated),
        )
