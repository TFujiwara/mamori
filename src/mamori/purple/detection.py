"""Detección y validación de reglas en el laboratorio (fase 3 y 5 del purple).

El buscador de rastros (fase 3) y el validador (fase 5) comparten el mismo
evaluador: un intérprete mínimo de la especificación Sigma (selecciones con
modificadores contains/startswith/endswith/equals y condiciones planas
``and``/``or``). Es una referencia honesta para el laboratorio, no un motor
completo: sin paréntesis, ni negación, ni correlaciones — para eso está el
motor de la organización tras la revisión humana.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from mamori.purple.emulator import Technique


@runtime_checkable
class DetectionBackend(Protocol):
    """Buscador de rastros: ¿la telemetría contiene rastros de la técnica?"""

    def search(self, technique: Technique, telemetry: list[dict[str, Any]]) -> bool: ...


def _field_matches(event: dict[str, Any], field_spec: str, expected: Any) -> bool:
    """Evalúa ``Campo|modificador: valor`` contra un evento de telemetría.

    Modificador desconocido → no coincide (conservador: mejor un hueco que
    una alerta inventada).
    """
    if "|" in field_spec:
        field_name, modifier = field_spec.split("|", 1)
    else:
        field_name, modifier = field_spec, "equals"
    raw = event.get(field_name.strip())
    if raw is None:
        return False
    value = str(raw)
    expected_str = str(expected)
    if modifier == "contains":
        return expected_str in value
    if modifier == "startswith":
        return value.startswith(expected_str)
    if modifier == "endswith":
        return value.endswith(expected_str)
    if modifier == "equals":
        return value == expected_str
    return False


def _selection_hits(selection: dict[str, Any], event: dict[str, Any]) -> bool:
    """Una selección coincide con un evento si cumple TODOS sus campos."""
    if not selection:
        return False
    return all(_field_matches(event, field_spec, expected) for field_spec, expected in selection.items())


def _condition_hits(
    condition: str, selections: dict[str, dict[str, Any]], event: dict[str, Any]
) -> bool:
    """Evalúa la condición contra UN evento (semántica Sigma: cada selección
    se evalúa sobre el mismo evento; nada de coincidencias divididas entre
    eventos distintos)."""
    if " and " in condition:
        return all(
            _selection_hits(selections.get(name.strip(), {}), event)
            for name in condition.split(" and ")
        )
    if " or " in condition:
        return any(
            _selection_hits(selections.get(name.strip(), {}), event)
            for name in condition.split(" or ")
        )
    return _selection_hits(selections.get(condition, {}), event)


def rule_matches(rule: dict[str, Any], events: list[dict[str, Any]]) -> bool:
    """True si la regla Sigma genera alerta sobre `events` (referencia lab).

    Soporta condiciones planas: ``selection``, ``a and b``, ``a or b``.
    """
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        return False
    condition = str(detection.get("condition", "")).strip()
    if not condition:
        return False
    selections = {k: v for k, v in detection.items() if k != "condition"}
    return any(
        _condition_hits(condition, selections, event) for event in events
    )


class RuleSetDetector:
    """Detección base: ¿alguna regla del conjunto ya alerta sobre la técnica?

    Con el conjunto de reglas vigente del laboratorio (antes de que purple
    proponga nuevas), una técnica no detectada por este buscador es un hueco
    de visibilidad real.
    """

    def __init__(self, rules: list[dict[str, Any]] | None = None):
        self.rules: list[dict[str, Any]] = rules or []

    def search(self, technique: Technique, telemetry: list[dict[str, Any]]) -> bool:
        return any(rule_matches(rule, telemetry) for rule in self.rules)
