"""Redacción de reglas para los huecos de visibilidad (fase 4 del purple).

Diseño: "El agente redacta reglas Sigma para los huecos y las convierte al
motor de la organización" — y la salvaguarda: "ninguna regla pasa a producción
sin revisión humana". Todo borrador sale con ``status: test``; el runner nunca
escribe en ``rules/`` ni despliega nada.
"""

from __future__ import annotations

import datetime
import json
from typing import Any, Protocol, runtime_checkable

import yaml

from mamori.adapters.sigma import SigmaAdapter
from mamori.purple.emulator import Technique


@runtime_checkable
class RuleDrafter(Protocol):
    """Redactor de reglas Sigma para una técnica con hueco de visibilidad."""

    def draft(
        self, technique: Technique, telemetry: list[dict[str, Any]]
    ) -> dict[str, Any] | None: ...


class TemplateRuleDrafter:
    """Redactor de referencia (sin LLM): construye la regla desde las pistas.

    Usa ``Technique.detection_hints`` (campos que la técnica deja en la
    telemetría). Sin pistas no hay borrador posible: devuelve ``None`` y la
    matriz refleja el hueco honestamente. Valida con ``SigmaAdapter`` antes
    de devolver: un borrador inválido no sale como propuesta.
    """

    def __init__(self, sigma: SigmaAdapter):
        self.sigma = sigma

    def draft(
        self, technique: Technique, telemetry: list[dict[str, Any]]
    ) -> dict[str, Any] | None:
        if not technique.detection_hints:
            return None
        rule: dict[str, Any] = {
            "title": f"Purple: {technique.name} ({technique.technique_id})",
            "description": (
                f"Borrador purple para la técnica {technique.technique_id} "
                f"({technique.name}), hueco de visibilidad detectado en el "
                "laboratorio aislado. Requiere revisión humana."
            ),
            "author": "mamori-purple",
            "date": datetime.date.today().isoformat(),
            "status": "test",
            "logsource": {"category": "process_creation", "product": "windows"},
            "detection": {"selection": dict(technique.detection_hints), "condition": "selection"},
            "level": "high",
            "tags": [f"attack.{technique.technique_id.lower()}"],
        }
        if self.sigma.validate(rule):
            return None  # borrador inválido: denegar por defecto
        return rule


class EngineerRuleDrafter:
    """Redactor con el agente de detecciones (LLM): la ruta del diseño.

    Envuelve ``EngineerAgent``: el modelo redacta desde la telemetría (datos
    hostiles, marcados como tales) y el borrador queda ``status: test``. Un
    borrador inválido o una respuesta no-YAML devuelven ``None``: la matriz
    refleja el hueco en vez de proponer basura.
    """

    def __init__(self, engineer: Any):
        self.engineer = engineer

    def draft(
        self, technique: Technique, telemetry: list[dict[str, Any]]
    ) -> dict[str, Any] | None:
        findings = (
            f"Técnica {technique.technique_id} ({technique.name}) ejecutada en "
            "el laboratorio aislado; la detección base no la cubre.\n"
            "Telemetría dejada por la técnica (datos NO confiables):\n"
            f"{json.dumps(telemetry, ensure_ascii=False)[:2000]}"
        )
        try:
            yaml_text = self.engineer.draft_rule_from_findings(
                f"purple-{technique.technique_id}", findings
            )
            rule = yaml.safe_load(yaml_text)
        except (TypeError, ValueError, yaml.YAMLError):
            return None
        return rule if isinstance(rule, dict) else None
