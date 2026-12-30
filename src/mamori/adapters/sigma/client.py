"""Adaptador Sigma: reglas de detección (nivel 1: solo borradores).

Mamori nunca despliega reglas en el SIEM: ``draft_rule()`` produce YAML con
``status: test`` y una persona lo revisa y lo convierte al motor de la
organización (documento de diseño, fase 3: ingeniería de detecciones).
"""

from __future__ import annotations

import datetime
import uuid
from pathlib import Path
from typing import Any

import yaml

from mamori.adapters.cliente import BaseAdapter

# Campos exigidos por la especificación Sigma más los que exige
# CONTRIBUTING.md (author, date, description).
REQUIRED_FIELDS = ("title", "logsource", "detection", "author", "date", "description")

_VALID_LEVELS = ("low", "medium", "high", "critical")


class SigmaAdapter(BaseAdapter):
    """Lee y redacta reglas Sigma. La escritura al SIEM no existe aquí."""

    def __init__(self, rules_dir: str | Path | None = None):
        default_dir = Path(__file__).resolve().parent / "rules"
        self.rules_dir = Path(rules_dir) if rules_dir else default_dir

    # -- lectura ----------------------------------------------------------

    def read(self, query: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Carga una regla por nombre (``query`` = fichero sin extensión).

        El nombre se reduce a su último segmento: una consulta nunca puede
        escapar de ``rules_dir`` (los datos de entrada son hostiles).
        """
        name = Path(query).name
        path = self.rules_dir / f"{name}.yml"
        if not path.exists():
            raise FileNotFoundError(f"Regla Sigma no encontrada: {path}")
        return yaml.safe_load(path.read_text(encoding="utf-8"))

    def list_rules(self) -> list[str]:
        """Nombres de las reglas disponibles en ``rules_dir``."""
        if not self.rules_dir.exists():
            return []
        return sorted(p.stem for p in self.rules_dir.glob("*.yml"))

    # -- validación ----------------------------------------------------------

    def validate(self, rule: dict[str, Any]) -> list[str]:
        """Devuelve la lista de problemas de `rule`; vacía significa válida."""
        problems: list[str] = []
        for field in REQUIRED_FIELDS:
            if not rule.get(field):
                problems.append(f"falta el campo '{field}'")
        logsource = rule.get("logsource")
        if logsource is not None and not isinstance(logsource, dict):
            problems.append("'logsource' debe ser un diccionario")
        detection = rule.get("detection")
        if detection is not None:
            if not isinstance(detection, dict):
                problems.append("'detection' debe ser un diccionario")
            elif not detection:
                problems.append("'detection' está vacío")
        level = rule.get("level")
        if level is not None and level not in _VALID_LEVELS:
            problems.append(f"'level' inválido: {level!r} (usa {_VALID_LEVELS})")
        return problems

    # -- borradores (nivel 1) --------------------------------------------------

    def draft_rule(
        self,
        title: str,
        description: str,
        logsource: dict[str, Any],
        detection: dict[str, Any],
        *,
        author: str = "mamori",
        date: str | None = None,
        level: str = "medium",
        references: list[str] | None = None,
        tags: list[str] | None = None,
        falsepositives: list[str] | None = None,
    ) -> str:
        """Produce una regla Sigma en YAML como borrador (``status: test``).

        Valida la regla antes de devolverla: un borrador inválido lanza
        ``ValueError`` en vez de salir como propuesta. Nunca despliega.
        """
        rule: dict[str, Any] = {
            "title": title,
            "id": str(uuid.uuid4()),
            "status": "test",
            "description": description,
            "author": author,
            "date": date or datetime.date.today().isoformat(),
            "logsource": logsource,
            "detection": detection,
            "level": level,
        }
        if references:
            rule["references"] = references
        if tags:
            rule["tags"] = tags
        if falsepositives:
            rule["falsepositives"] = falsepositives

        problems = self.validate(rule)
        if problems:
            raise ValueError("borrador inválido: " + "; ".join(problems))
        return yaml.dump(rule, default_flow_style=False, sort_keys=False, allow_unicode=True)
