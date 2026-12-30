"""Generador de informes Markdown con evidencia."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mamori.core.case_graph import NODE_TYPE_ACTION, CaseGraph, CaseNode
from mamori.report.mitre_data import (
    ORIGIN_RULE,
    UNMAPPED,
    MitreCorpusSet,
    map_verified,
)


def corpus_header(corpus: MitreCorpusSet | None) -> str:
    """Línea de procedencia del corpus para la sección de mapeo: versión
    fijada de cada corpus cargado, o aviso de que no hay corpus (todo
    «sin mapear»)."""
    if corpus is None:
        return "Corpus MITRE no cargado: sin verificación — todo «sin mapear»."
    ca, ct = corpus.attack, corpus.atlas
    if ca is not None and ct is not None:
        return f"Corpus: ATT&CK {ca.version} + ATLAS {ct.version} (verificados por checksum)"
    if ca is not None:
        return f"Corpus: ATT&CK {ca.version} (ATLAS no disponible — sin verificar)"
    if ct is not None:
        return f"Corpus: ATLAS {ct.version} (ATT&CK no disponible — sin verificar)"
    return "Corpus MITRE no disponible: sin verificación — todo «sin mapear»."


class ReportGenerator:
    """Genera un informe Markdown donde cada afirmación enlaza a evidencia."""

    def generate(
        self,
        case_id: str,
        graph: CaseGraph,
        audit: Any = None,
        corpus: MitreCorpusSet | None = None,
    ) -> str:
        case_node = graph.get_case(case_id)
        if not case_node:
            return f"## Error: Caso {case_id} no encontrado"

        nodes = graph.query_nodes()
        _ = self._get_edges_for_case(case_id, graph)

        lines = [
            f"# Informe del caso {case_id}",
            "",
            "## Objetivo",
            case_node.data,
            "",
            "## Hallazgos",
            "",
        ]

        for node in nodes:
            if node.node_type in ("case", NODE_TYPE_ACTION):
                continue
            lines.extend(self._format_node(node, graph))

        lines.extend(self._format_actions(nodes, audit))

        # Mapeo MITRE: cada hallazgo contra los corpora verificados por
        # checksum. Sin correspondencia verificada (o sin corpus), «sin
        # mapear» (denegar por defecto: no se afirma mappings no verificados).
        lines.extend(["", "## Mapeo MITRE", "", corpus_header(corpus), ""])
        for node in nodes:
            if node.node_type in ("case", NODE_TYPE_ACTION):
                continue
            matches = map_verified(node.data, corpus)
            if not matches:
                lines.append(f"- [{node.node_type}]({node.id}) → {UNMAPPED}")
            else:
                for m in matches:
                    origin = f"{m.source} {m.version} — {m.origin}"
                    if m.origin == ORIGIN_RULE:
                        lines.append(
                            f"- [{node.node_type}]({node.id}) → **{m.technique_id}** "
                            f"{m.name} ({origin} («{m.keyword}»))"
                        )
                    else:
                        lines.append(
                            f"- [{node.node_type}]({node.id}) → **{m.technique_id}** "
                            f"{m.name} ({origin}) (keyword «{m.keyword}»)"
                        )

        lines.extend(["", "## Cadena de evidencia", "", ""])
        for node in nodes:
            related = graph.get_related(node.id, "evidencia de")
            if related:
                for r in related:
                    lines.append(f"- {node.node_type} → evidencia de → {r.node_type}")

        lines.append("")
        return "\n".join(lines)

    def _format_actions(self, nodes: list[CaseNode], audit: Any) -> list[str]:
        """Sección de acciones de respuesta: propuesta + estado vivo del log."""
        actions = [n for n in nodes if n.node_type == NODE_TYPE_ACTION]
        if not actions:
            return []
        lines = ["", "## Acciones de respuesta", ""]
        for node in actions:
            data = json.loads(node.data)
            status = self._live_status(node.id, audit) if audit else data.get("status", "proposed")
            lines.append(
                f"- **{data.get('action_type')}** sobre `{data.get('target_type')}` "
                f"`{data.get('target_id')}` — inversa: `{data.get('inverse_type')}` "
                f"— estado: **{status}**"
            )
            lines.append(
                f"  *Propuesta por {node.source_agent}; decisiones en el log de auditoría firmado.*"
            )
        return lines

    @staticmethod
    def _live_status(proposal_id: str, audit: Any) -> str:
        entries = audit.entries_for(proposal_id)
        return entries[-1].decision if entries else "proposed"

    def _format_node(self, node: CaseNode, graph: CaseGraph) -> list[str]:
        data = json.loads(node.data)
        lines = [
            f"### [{node.node_type}]({node.id})",
            f"*Creado por {node.source_agent} con {node.source_tool}*  ",
            f"*Modelo: {node.model_used}*  ",
            f"*Procedencia: {node.source_query or 'consulta interna'}*",
            "",
        ]

        # Mostrar datos principales
        for key, value in data.items():
            if key in ("task_id", "analysis"):
                if key == "analysis":
                    lines.append(f"**Análisis:**\n```\n{value}\n```")
                else:
                    lines.append(f"**Tarea:** {value}")
            else:
                lines.append(f"- **{key}:** {value}")
            lines.append("")

        # Verificar integridad
        if graph.verify_chain(node.id):
            lines.append("*✓ Cadena de integridad verificada*")
        else:
            lines.append("*✗ ADVERTENCIA: Cadena de integridad fallida*")

        lines.append("")
        return lines

    def _get_edges_for_case(self, case_id: str, graph: CaseGraph) -> list[Any]:
        # Simplificado: en futuro se filtra por caso real
        return []

    def save(self, case_id: str, content: str, output_dir: str = "reports") -> Path:
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        path = Path(output_dir) / f"{case_id}_informe.md"
        path.write_text(content, encoding="utf-8")
        return path