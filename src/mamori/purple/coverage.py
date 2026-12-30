"""Matriz de cobertura por técnica ATT&CK (informe final del modo purple).

Diseño, fase 6: "Matriz de cobertura por técnica ATT&CK: ejecutada,
detectada, regla propuesta, validada".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class CoverageRow:
    """Estado de una técnica a lo largo de las seis fases del purple."""

    technique_id: str
    technique_name: str
    executed: bool = False
    detected: bool = False  # la detección base ya cubría la técnica (fase 3)
    rule: dict[str, Any] | None = None  # borrador propuesto (fase 4), status: test
    validated: bool = False  # la regla alerta en la re-emulación sin FPs (fase 5)
    notes: list[str] = field(default_factory=list)

    @property
    def rule_title(self) -> str | None:
        if self.rule:
            return str(self.rule.get("title"))
        return None


class CoverageMatrix:
    """Matriz acumulada por técnica, con exportación Markdown."""

    def __init__(self) -> None:
        self.rows: dict[str, CoverageRow] = {}

    def _row(self, technique_id: str, technique_name: str) -> CoverageRow:
        if technique_id not in self.rows:
            self.rows[technique_id] = CoverageRow(technique_id, technique_name)
        elif technique_name and not self.rows[technique_id].technique_name:
            # El nombre puede llegar después de los primeros registros.
            self.rows[technique_id].technique_name = technique_name
        return self.rows[technique_id]

    def record_execution(self, technique_id: str, technique_name: str) -> CoverageRow:
        row = self._row(technique_id, technique_name)
        row.executed = True
        return row

    def record_detection(self, technique_id: str, detected: bool) -> None:
        self._row(technique_id, "").detected = detected

    def record_rule(self, technique_id: str, rule: dict[str, Any]) -> None:
        row = self._row(technique_id, "")
        row.rule = rule

    def record_validation(self, technique_id: str, validated: bool, note: str = "") -> None:
        row = self._row(technique_id, "")
        row.validated = validated
        if note:
            row.notes.append(note)

    def gaps(self) -> list[CoverageRow]:
        """Técnicas ejecutadas que la detección base no cubre (huecos)."""
        return [r for r in self.rows.values() if r.executed and not r.detected]

    def uncovered(self) -> list[CoverageRow]:
        """Huecos que además siguen sin validación tras la ingeniería."""
        return [r for r in self.gaps() if not r.validated]

    def to_markdown(self) -> str:
        lines = [
            "# Matriz de cobertura purple",
            "",
            "| Técnica | Nombre | Ejecutada | Detectada (base) | Regla propuesta | Validada |",
            "|---------|--------|-----------|------------------|-----------------|----------|",
        ]
        for row in self.rows.values():
            rule = row.rule_title or "—"
            lines.append(
                f"| {row.technique_id} | {row.technique_name} "
                f"| {'✅' if row.executed else '—'} "
                f"| {'✅' if row.detected else '❌'} "
                f"| {rule} "
                f"| {'✅' if row.validated else '❌'} |"
            )
            for note in row.notes:
                lines.append(f"| | | | | | ⚠️ {note} |")
        lines.append("")
        lines.append(
            "Las reglas propuestas son borradores (`status: test`): ninguna pasa "
            "a producción sin revisión humana."
        )
        return "\n".join(lines)
