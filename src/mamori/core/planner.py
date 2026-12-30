"""Planificador: descompone el objetivo en tareas y elige la siguiente."""

from __future__ import annotations

from dataclasses import dataclass

from mamori.core.case_graph import CaseGraph


@dataclass
class Task:
    """Una tarea a ejecutar por un agente worker."""
    id: str
    description: str
    agent: str  # reader, engineer, responder
    dependencies: list[str] = None  # IDs de tareas previas
    status: str = "pending"  # pending, running, done, failed
    result: str | None = None


class Planner:
    """Descompone el objetivo en tareas y decide la siguiente a ejecutar."""

    def __init__(self, case_graph: CaseGraph):
        self.graph = case_graph
        self.tasks: list[Task] = []

    def plan_from_objective(self, objective: str, scope: list[str]) -> list[Task]:
        """Plan inicial basado en la fase del roadmap.

        Para v0.1 (triaje de alertas):
        1. Obtener detalles de la alerta
        2. Obtener contexto del host afectado
        3. Mapear a MITRE ATT&CK
        4. Generar informe con evidencias
        """
        self.tasks = [
            Task(
                id="task_fetch_alert",
                description="Obtener y analizar la alerta del SIEM",
                agent="reader",
            ),
            Task(
                id="task_host_context",
                description="Obtener contexto del host afectado (logs, procesos)",
                agent="reader",
                dependencies=["task_fetch_alert"],
            ),
            Task(
                id="task_mitre_mapping",
                description="Mapear técnicas observadas a MITRE ATT&CK",
                agent="reader",
                dependencies=["task_fetch_alert", "task_host_context"],
            ),
            Task(
                id="task_report",
                description="Generar informe Markdown con evidencias",
                agent="reader",
                dependencies=["task_mitre_mapping"],
            ),
        ]
        return self.tasks

    def plan_containment(self, objective: str, scope: list[str]) -> list[Task]:
        """Plan de contención (v0.4): analizar → proponer respuesta → informe.

        La tarea de respuesta PROPONE (nivel 1); ejecutar exige aprobación humana
        explícita vía ``ApprovalGate`` — el planificador nunca planifica la
        ejecución directa de una acción.
        """
        self.tasks = [
            Task(
                id="task_analyze",
                description="Analizar la evidencia del caso (alerta, host, indicadores)",
                agent="reader",
            ),
            Task(
                id="task_propose_response",
                description=(
                    "Proponer acción de respuesta con evidencia; queda pendiente "
                    "de aprobación humana"
                ),
                agent="responder",
                dependencies=["task_analyze"],
            ),
            Task(
                id="task_report",
                description="Generar informe Markdown con evidencias y acciones",
                agent="reader",
                dependencies=["task_propose_response"],
            ),
        ]
        return self.tasks

    def next_task(self) -> Task | None:
        """Devuelve la siguiente tarea lista para ejecutar."""
        for task in self.tasks:
            if task.status != "pending":
                continue
            deps_met = all(
                t.status == "done"
                for t in self.tasks
                if t.id in (task.dependencies or [])
            )
            if deps_met:
                return task
        return None

    def complete_task(self, task_id: str, result: str | None = None, status: str = "done") -> None:
        task = next((t for t in self.tasks if t.id == task_id), None)
        if task:
            task.status = status
            task.result = result

    def all_done(self) -> bool:
        return all(t.status in ("done", "failed") for t in self.tasks)