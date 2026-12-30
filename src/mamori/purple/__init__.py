"""Modo purple (v0.5): emulación en laboratorio aislado y matriz de cobertura.

Opcional y fuera del núcleo (el núcleo nunca lo importa). Salvaguardas:

- Se niega a arrancar si el laboratorio no demuestra aislamiento.
- Ninguna regla pasa a producción sin revisión humana (borradores ``test``).
- Sin arsenal ofensivo en el repositorio: los backends de emulación reales
  (Atomic Red Team, Caldera, ARTEX) son dependencias externas aparte.
"""

from mamori.purple.coverage import CoverageMatrix, CoverageRow, ProposedRule
from mamori.purple.detection import DetectionBackend, RuleSetDetector, rule_matches
from mamori.purple.drafting import EngineerRuleDrafter, RuleDrafter, TemplateRuleDrafter
from mamori.purple.emulator import EmulatorBackend, SyntheticEmulator, Technique, TechniqueExecution
from mamori.purple.isolation import IsolationReport, LabProbe, check_lab_isolation, default_probe
from mamori.purple.runner import LabIsolationError, PurpleReport, PurpleSession

__all__ = [
    "CoverageMatrix",
    "CoverageRow",
    "DetectionBackend",
    "EmulatorBackend",
    "EngineerRuleDrafter",
    "IsolationReport",
    "LabIsolationError",
    "LabProbe",
    "ProposedRule",
    "PurpleReport",
    "PurpleSession",
    "RuleDrafter",
    "RuleSetDetector",
    "SyntheticEmulator",
    "Technique",
    "TechniqueExecution",
    "TemplateRuleDrafter",
    "check_lab_isolation",
    "default_probe",
    "rule_matches",
]
