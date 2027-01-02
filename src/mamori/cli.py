"""CLI de Mamori."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

from mamori.adapters.action.base import ActionAdapter
from mamori.chat import ChatTarget, chat_target_name, chat_turn, new_session
from mamori.core.case_graph import CaseGraph
from mamori.core.orchestrator import Orchestrator
from mamori.core.planner import Planner
from mamori.core.policy import PolicyEngine
from mamori.detections import (
    DetectionBadResponseError,
    DetectionUnreachableError,
    ExternalDetection,
)
from mamori.llm.errors import NetworkError
from mamori.report.generator import ReportGenerator


class AlertError(Exception):
    """Fallos de la fuente de alertas (red o API Wazuh) — espejo de
    ``AlertError.Unreachable`` de Blood: no se pudo contactar al manager."""


def cmd_triage(args: argparse.Namespace) -> int:
    """MVP v0.1: triaje de alertas de Wazuh."""
    case_graph = CaseGraph(args.database)
    policy = PolicyEngine()
    orchestrator = Orchestrator(case_graph, policy)

    # 1. Abrir caso
    case_id = f"case-{args.alert_id}"
    case = orchestrator.open_case(
        case_id=case_id,
        objective=f"Triaje de alerta Wazuh {args.alert_id}",
        scope=args.scope or [],
    )

    print(f"📋 Caso abierto: {case_id}")
    print(f"   Objetivo: {case.objective}")

    # 2. Obtener datos del adaptador Wazuh
    if args.adapter != "wazuh":
        print("⚠️  Solo se soporta 'wazuh' como adaptador en v0.1")
        return 1

    try:
        adapter_data = _fetch_wazuh_alert(args.alert_id, args.wazuh_host, args.wazuh_user, args.wazuh_password)
        print(f"🔍 Alerta obtenida: {args.alert_id}")
    except AlertError as e:
        print(f"❌ Error conectando a Wazuh: {e}")
        return 1

    # 3. Configurar LLM
    llm = _build_llm(args)
    if llm is None:
        return 1

    # 4. Ejecutar plan
    planner = Planner(case_graph)
    tasks = planner.plan_from_objective(case.objective, case.scope)
    print(f"📝 Plan: {len(tasks)} tareas")

    from mamori.agents.reader.agent import ReaderAgent
    reader = ReaderAgent(llm, case_graph, case_id=case_id)

    for task in tasks:
        task_instance = planner.next_task()
        if task_instance is None:
            break

        print(f"  ▶ Ejecutando: {task_instance.description}")
        result = reader.execute_task(task_instance.id, task_instance.description, adapter_data)
        planner.complete_task(task_instance.id, result)

        if not orchestrator.check_limits(case):
            print("  ⚠️  Límite alcanzado, deteniendo ejecución")
            break

    # 5. Generar informe
    report_gen = ReportGenerator()
    report = report_gen.generate(case_id, case_graph)

    if args.output:
        path = report_gen.save(case_id, report, args.output)
        print(f"📄 Informe guardado: {path}")
    else:
        print("\n--- INFORME ---\n")
        print(report)

    # 6. Cerrar caso
    orchestrator.close_case(case)
    return 0


def cmd_respond(args: argparse.Namespace) -> int:
    """v0.4: propuesta de respuesta con aprobación humana interactiva.

    La aprobación exige terminal interactiva (TTY) e identidad humana: nunca la
    concede el modelo ni un modo automático. El nivel 2 se activa de forma
    explícita con --enable-response (desactivado por defecto).
    """
    from mamori.adapters.darktrace import DarktraceError
    from mamori.adapters.wazuh.client import WazuhError
    from mamori.agents.reader.agent import ReaderAgent
    from mamori.agents.responder.agent import ResponderAgent
    from mamori.core.approval import ApprovalError, ApprovalGate
    from mamori.core.audit import AuditLog
    from mamori.core.case_graph import NODE_TYPE_ALERT
    from mamori.core.policy import PermissionLevel

    case_graph = CaseGraph(args.database)
    # Clave del log firmado: secreto del operador vía entorno; nunca en el
    # contexto del modelo (modelo de amenazas: compromiso de credenciales).
    audit_key = os.environ.get("MAMORI_AUDIT_KEY")
    audit = AuditLog(args.audit_database, signing_key=audit_key)
    if not audit_key:
        print("⚠️  MAMORI_AUDIT_KEY sin definir: el log queda encadenado pero sin firmar.")

    policy = PolicyEngine()
    if args.enable_response:
        policy.level = PermissionLevel.ACT_APPROVED
    orchestrator = Orchestrator(case_graph, policy)

    case_id = f"case-{args.alert_id}"
    case = orchestrator.open_case(
        case_id=case_id,
        objective=f"Contención de alerta Wazuh {args.alert_id}",
        scope=args.scope or [],
    )
    print(f"📋 Caso abierto: {case_id}")

    if args.adapter != "wazuh":
        print("⚠️  Solo se soporta 'wazuh' como adaptador")
        return 1

    try:
        adapter_data = _fetch_wazuh_alert(
            args.alert_id, args.wazuh_host, args.wazuh_user, args.wazuh_password
        )
    except AlertError as e:
        print(f"❌ Error conectando a Wazuh: {e}")
        return 1

    llm = _build_llm(args)
    if llm is None:
        return 1

    planner = Planner(case_graph)
    tasks = planner.plan_containment(case.objective, case.scope)
    print(f"📝 Plan de contención: {len(tasks)} tareas.")

    # 1. Análisis (lector, nivel 0) → evidencia en el grafo
    reader = ReaderAgent(llm, case_graph, case_id=case_id)
    analysis = reader.execute_task("task_analyze", "Analizar la evidencia del caso", adapter_data)
    planner.complete_task("task_analyze", result=analysis)
    evidence_ids = [n.id for n in case_graph.query_nodes(node_type=NODE_TYPE_ALERT)]

    # 2. Propuesta (responder, nivel 1): queda pendiente de aprobación
    gate = ApprovalGate(case_graph, audit, policy, _build_execution_registry())
    responder = ResponderAgent(llm, case_graph, gate, case_id=case_id)
    proposal = responder.propose_response(
        "task_propose_response", analysis, evidence_node_ids=evidence_ids
    )

    if proposal is None:
        print("💡 El agente de respuesta no propuso ninguna acción justificada "
              "(o la propuesto queda fuera del registro).")
        planner.complete_task("task_propose_response", result="sin propuesta")
    else:
        planner.complete_task(
            "task_propose_response", result=f"{proposal['action_type']} (pendiente)"
        )
        print(f"💡 Propuesta: {proposal['action_type']} sobre "
              f"{proposal['target_type']} `{proposal['target_id']}` "
              f"(inversa: {proposal['inverse_type']}) — estado: {proposal['status']}")
        print("   Adaptador: capa de producción cableada del entorno (WazuhManager"
              " + Darktrace); sin configuración las escrituras rehúsan tipadas.")

        # 3. Aprobación humana interactiva: TTY obligatorio
        if not sys.stdin.isatty():
            print("❌ Sin terminal interactiva no se aprueba: la aprobación de "
                  "nivel 2 debe ser humana. La propuesta queda pendiente.")
            orchestrator.close_case(case)
            return 1

        approver = input("👤 Aprobador (identidad humana): ").strip()
        if not approver:
            print("💡 Sin aprobador identificado: la propuesta queda pendiente.")
        else:
            answer = input(
                f"❓ ¿Apruebas {proposal['action_type']} sobre {proposal['target_id']}? [y/N] "
            ).strip().lower()
            try:
                if answer == "y":
                    gate.approve(proposal["id"], approver)
                    print("✅ Aprobada y registrada en el log firmado.")
                    if args.enable_response:
                        try:
                            result = gate.execute(proposal["id"])
                            print(f"⚡ Ejecutada: {result['result']}")
                        except (PermissionError, ApprovalError) as e:
                            print(f"⛔ Política bloqueó la ejecución: {e}")
                        except (WazuhError, DarktraceError) as e:
                            print(f"⛔ El adaptador rechazó la ejecución: {e}")
                    else:
                        print("ℹ️  Nivel 2 inactivo (usa --enable-response para "
                              "ejecutar): la acción queda aprobada pero sin ejecutar.")
                else:
                    gate.deny(proposal["id"], approver, reason="Denegada en prompt interactivo")
                    print("🚫 Denegada; registrada en el log firmado.")
            except PermissionError as e:
                print(f"⛔ {e}")

    # 4. Informe con las acciones y su estado vivo desde el log firmado
    report_gen = ReportGenerator()
    report = report_gen.generate(case_id, case_graph, audit=audit)
    planner.complete_task("task_report", result="informe generado")

    if args.output:
        path = report_gen.save(case_id, report, args.output)
        print(f"📄 Informe guardado: {path}")
    else:
        print("\n--- INFORME ---\n")
        print(report)

    print(f"🧾 Cadena de auditoría íntegra: {audit.verify_chain()}")
    orchestrator.close_case(case)
    return 0


def cmd_sign_plugin(args: argparse.Namespace) -> int:
    """v1.0: firma el manifiesto de un plugin con la clave del operador."""
    from mamori.plugins import sign_plugin
    from mamori.plugins.signing import PluginManifest, module_sha256

    plugin_dir = Path(args.plugin_dir)
    manifest_path = plugin_dir / "plugin.json"
    if not manifest_path.is_file():
        print(f"❌ Falta el manifiesto {manifest_path}")
        return 1

    # El autor construye el manifiesto: si no trae hash, se calcula del módulo.
    try:
        manifest = PluginManifest.from_json(manifest_path.read_text(encoding="utf-8"))
    except (ValueError, KeyError, TypeError) as e:
        print(f"❌ Manifiesto ilegible: {e}")
        return 1

    module_path = plugin_dir / manifest.module
    if not module_path.is_file():
        print(f"❌ El módulo declarado no existe: {manifest.module}")
        return 1
    digest = module_sha256(module_path)
    if digest != manifest.module_sha256:
        # Re-sella el hash con el código actual: es el momento de sellar.
        sealed = PluginManifest(
            name=manifest.name,
            version=manifest.version,
            module=manifest.module,
            class_name=manifest.class_name,
            module_sha256=digest,
            description=manifest.description,
        )
        manifest_path.write_text(sealed.to_json() + "\n", encoding="utf-8")
        print(f"🔒 Hash del módulo sellado en el manifiesto: {digest[:16]}…")

    key = os.environ.get("MAMORI_PLUGIN_KEY")
    if not key:
        print("❌ MAMORI_PLUGIN_KEY sin definir: sin clave del operador no se firma "
              "(denegar por defecto).")
        return 1
    sig_path = sign_plugin(plugin_dir, key)
    print(f"🔏 Plugin firmado: {sig_path}")
    return 0


def _derived_audit(database: str) -> str:
    """Path del log de auditoría derivado del del grafo (SQLite: un .db →
    par .db de auditoría; el grafo y el log son almacenes separados)."""
    return database + ".audit.db"


def _corpus_for_report():
    """Carga los corpora MITRE para el informe (best effort): si un corpus
    falta o no verifica su checksum, avisa y sigue sin él — el informe marca
    «sin mapear» lo no verificado (denegar por defecto). Devuelve None si no
    carga ninguno (sección «sin mapear» completa)."""
    from mamori.core.knowledge import KnowledgeKind
    from mamori.report.mitre_data import (
        MitreCorpus,
        MitreCorpusSet,
        MitreDataBad,
        MitreDataChecksum,
        MitreDataMissing,
        corpus_default,
    )

    def load(kind: KnowledgeKind, name: str, path: str) -> MitreCorpus | None:
        try:
            return corpus_default(kind)
        except MitreDataMissing:
            print(f"⚠️  Corpus {name} no aprovisionado ({path}): informe sin verificación {name}")
        except MitreDataChecksum:
            print(
                f"⚠️  Corpus {name} no verifica su sha256 (corrupto u otra versión): "
                f"informe sin verificación {name}"
            )
        except (MitreDataBad, OSError):
            print(f"⚠️  Corpus {name} ilegible (no es un bundle STIX): informe sin verificación {name}")
        return None

    attack = load(KnowledgeKind.ATTACK, "ATT&CK", "data/mitre/enterprise-attack.json")
    atlas = load(KnowledgeKind.ATLAS, "ATLAS", "data/mitre/stix-atlas.json")
    if attack is None and atlas is None:
        return None
    return MitreCorpusSet(attack=attack, atlas=atlas)


def cmd_watch(args: argparse.Namespace) -> int:
    """v1.0: producto Watch (lector, nivel 0) — leer telemetría cruda y
    agrupar alertas en casos. Abre un caso, agrupa en él una o más alertas
    de Wazuh, ejecuta el plan lector y genera el informe con los corpora
    MITRE verificados (si están aprovisionados). Nunca toma acciones."""
    from mamori.agents.reader.agent import ReaderAgent
    from mamori.core.audit import AuditLog

    if not args.alert_ids:
        print("❌ watch necesita al menos un --alert-id")
        return 1
    if args.adapter != "wazuh":
        print("⚠️  Solo se soporta 'wazuh' como adaptador en v1.0")
        return 1
    if args.model not in ("ollama", "openai", "anthropic"):
        print("❌ Modelo no reconocido. Usa 'ollama', 'openai' o 'anthropic'")
        return 1

    graph = CaseGraph(args.database)
    # Producto Watch: el log se compone con agente+perfil (esquema 2).
    audit = AuditLog(_derived_audit(args.database), agent="watch", profile="reader")
    policy = PolicyEngine()
    orchestrator = Orchestrator(graph, policy, audit)

    # 1. Abrir caso: todas las alertas pedidas se agrupan en uno solo.
    ids = "+".join(args.alert_ids)
    case_id = f"case-{ids}"
    case = orchestrator.open_case(
        case_id=case_id,
        objective=f"Watch: agrupar alertas {ids}",
        scope=args.scope or [],
    )
    print(f"📋 Caso abierto: {case_id}")

    # 2. Leer cada alerta y agrupar (Watch: telemetría cruda, nivel 0).
    alert_data: dict[str, Any] = {}
    for aid in args.alert_ids:
        try:
            alert_data[aid] = _fetch_wazuh_alert(
                aid, args.wazuh_host, args.wazuh_user, args.wazuh_password
            )
        except AlertError as e:
            print(f"❌ Error conectando a Wazuh: {e}")
            return 1
    print(f"🔍 {len(alert_data)} datos de telemetría obtenidos y agrupados en el caso")

    # 3. Ejecutar plan (lector, nivel 0).
    planner = Planner(graph)
    tasks = planner.plan_from_objective(case.objective, case.scope)
    print(f"📝 Plan: {len(tasks)} tareas")
    llm = _build_llm(args)
    if llm is None:
        return 1
    reader = ReaderAgent(llm, graph, case_id=case_id)
    for _task in tasks:
        task_instance = planner.next_task()
        if task_instance is None:
            break
        print(f"  ▶ Ejecutando: {task_instance.description}")
        result = reader.execute_task(task_instance.id, task_instance.description, alert_data)
        planner.complete_task(task_instance.id, result)
        if not orchestrator.check_limits(case):
            print("  ⚠️  Límite alcanzado, deteniendo ejecución")
            break

    # 4. Informe (con los corpora MITRE verificados, si están aprovisionados).
    corpus = _corpus_for_report()
    report = ReportGenerator().generate(case_id, graph, corpus=corpus)
    if args.output:
        path = ReportGenerator().save(case_id, report, args.output)
        print(f"📄 Informe guardado: {path}")
    else:
        print("\n--- INFORME ---\n")
        print(report)

    # 5. Cerrar caso: el orquestador deja el rastro en el log firmado.
    orchestrator.close_case(case)
    return 0


def _run_hunt_vql(vql: str) -> dict[str, Any]:
    """Ejecuta la VQL de Hunt contra el servidor Velociraptor. La guarda de
    solo lectura del adaptador la revisa una vez más (defensa en
    profundidad). La config del cliente gRPC vía ``MAMORI_VRL_CONFIG``; los
    topes del escaneo de endpoints NO son de Hunt: Hunt solo lee."""
    from mamori.adapters.velociraptor.client import VelociraptorAdapter

    adapter = VelociraptorAdapter(
        os.environ.get("MAMORI_VRL_CONFIG", ""), org_id="", timeout=60, max_row=100
    )
    return adapter.run_vql(vql)


def cmd_hunt(args: argparse.Namespace) -> int:
    """v1.0: producto Hunt (lector, nivel 0) — investigar y correlacionar con
    consultas Velociraptor de solo lectura y acotadas. Una consulta que
    puede tocar el endpoint (hunt/collect/upload/exec/red, o sin alcance
    explícito) NO se ejecuta: pasa a ser una acción de nivel 2 con
    aprobación (denegar por defecto)."""
    from mamori.agents.products import hunt_query_level
    from mamori.core.audit import AuditLog
    from mamori.core.case_graph import NODE_TYPE_ARTIFACT
    from mamori.core.policy import PermissionLevel, ScopeRule

    graph = CaseGraph(args.database)
    # El caso debe existir: Hunt investiga dentro de un caso (denegar por
    # defecto ante un caso inexistente).
    if graph.get_case(args.case_id) is None:
        print(f"❌ El caso no existe: {args.case_id}")
        return 1
    # Producto Hunt: el log se compone con agente+perfil (esquema 2).
    audit = AuditLog(_derived_audit(args.database), agent="hunt", profile="reader")
    # Alcance explícito: sin él la consulta no está acotada (nivel 2).
    scope_rules = [
        ScopeRule(resource_type="host", resource_id=item) for item in args.scope
    ]
    # Nivel de la consulta: solo lectura y acotada → nivel 0; cualquier cosa
    # que pueda tocar el endpoint → nivel 2 con aprobación (no se ejecuta).
    level = hunt_query_level(args.vql, scope_rules)
    if level != PermissionLevel.OBSERVE:
        print(
            "⛔ Esta consulta puede tocar el endpoint o no está acotada: "
            "acción de nivel 2 con aprobación."
        )
        print("   Las consultas de solo lectura y acotadas se ejecutan en nivel 0 (Hunt).")
        return 1
    # Nivel 0: ejecutar la consulta de solo lectura.
    try:
        result = _run_hunt_vql(args.vql)
    except PermissionError as e:
        # Inalcanzable vía CLI (hunt_query_level ya filtró): defensa en
        # profundidad — se deniega igual.
        print(f"⛔ La consulta no es de solo lectura: {e}")
        return 1
    except ImportError as e:
        print(f"❌ {e}")
        return 1
    except Exception as e:  # noqa: BLE001 — transporte/respuesta: denegar por defecto
        print(f"❌ Error de Velociraptor: {e}")
        return 1
    # Hallazgo en el grafo del caso con procedencia completa (todo
    # verificable: cada afirmación enlaza a evidencia; la consulta es la
    # evidencia).
    rows = result.get("rows") or []
    node = graph.add_node(
        NODE_TYPE_ARTIFACT,
        {
            "case_id": args.case_id,
            "columns": result.get("columns") or [],
            "row_count": len(rows),
            "logs": result.get("logs") or [],
        },
        agent="hunt",
        tool="velociraptor",
        query=args.vql,
    )
    graph.add_edge(
        node.id, args.case_id, "evidencia de", agent="hunt", tool="velociraptor"
    )
    # Rastro en el log firmado: la consulta hecha queda registrada.
    audit.record("hunt", "hunt_query", target=args.case_id, detail=f"filas: {len(rows)}")
    print(f"🔍 Hunt: {len(rows)} filas (consulta de solo lectura y acotada — nivel 0)")
    return 0


def cmd_harden(args: argparse.Namespace) -> int:
    """v1.0: producto Harden (ingeniero, nivel 1) — redactar borradores
    Sigma a partir de los hechos validados del caso. Nunca recibe el
    binario ni sus cadenas en crudo: solo hechos ya validados (JSON con
    procedencia). El borrador sale `status: test`: nada se despliega solo,
    pasa a producción solo con tu aprobación y revisión humana."""
    import yaml

    from mamori.adapters.sigma import SigmaAdapter
    from mamori.agents.engineer.agent import EngineerAgent, harden_facts_ok
    from mamori.core.audit import AuditLog
    from mamori.core.case_graph import NODE_TYPE_ALERT

    graph = CaseGraph(args.database)
    # Producto Harden: el log se compone con agente+perfil (esquema 2).
    audit = AuditLog(_derived_audit(args.database), agent="harden", profile="engineer")
    if graph.get_case(args.case_id) is None:
        print(f"❌ El caso no existe: {args.case_id}")
        return 1
    # Hechos validados del caso: nodos cuyo dato pasa la guarda (objeto JSON,
    # sin binario). Harden no ve telemetría cruda: lo que no pasa la guarda
    # no llega al modelo (denegar por defecto).
    facts = [
        n.data for n in graph.query_nodes(node_type=NODE_TYPE_ALERT) if harden_facts_ok(n.data)
    ]
    if not facts:
        print(
            "❌ Sin hallazgos validados: Harden solo recibe hechos ya validados "
            "(JSON con procedencia)."
        )
        return 1
    findings = "Hallazgos validados del caso:\n" + "".join(f + "\n" for f in facts)
    llm = _build_llm(args)
    if llm is None:
        return 1
    engineer = EngineerAgent(llm, graph, SigmaAdapter(), case_id=args.case_id)
    # El borrador sale validado y con status: test (la tubería Engineer lo
    # fuerza: nada se despliega solo).
    try:
        draft = engineer.draft_rule_from_findings("task_harden", findings)
    except yaml.YAMLError as e:
        print(f"❌ La respuesta del modelo no es YAML legible: {e}")
        return 1
    except TypeError as e:
        print(f"❌ El modelo no devolvió una regla Sigma: {e}")
        return 1
    except ValueError as e:
        print(f"❌ Regla inválida: {e}")
        return 1
    # Rastro en el log firmado: el borrador queda registrado.
    audit.record(
        "harden", "draft_rule", target=args.case_id, detail="borrador Sigma (status: test)"
    )
    print("📝 Borrador propuesto (status: test): nada se despliega solo.")
    print("   Pasa a producción solo con tu aprobación y revisión humana.")
    print(draft)
    return 0


def cmd_contain(args: argparse.Namespace) -> int:
    """v1.0: producto Contain (responsable, nivel 2) — ejecutar una acción ya
    aprobada con su identificador. Nunca acepta texto libre: solo el
    identificador de un objeto de acción aprobado del grafo. Contain no
    cambia el estado de un caso a «contenido» por sí solo: ejecuta la acción
    aprobada y deja el rastro en el registro de auditoría (agente contain,
    perfil responder)."""
    import json as _json

    from mamori.adapters.darktrace import DarktraceError
    from mamori.adapters.wazuh.client import WazuhError
    from mamori.agents.products import ContainAgent
    from mamori.core.approval import ApprovalError, ApprovalGate
    from mamori.core.audit import AuditLog
    from mamori.core.case_graph import CaseNode
    from mamori.core.policy import PermissionLevel, PolicyEngine, ScopeRule

    graph = CaseGraph(args.database)
    # La acción aprobada debe existir (denegar por defecto: sin identificador
    # no hay nada que ejecutar).
    with graph.session() as sess:
        node = sess.query(CaseNode).filter_by(id=args.proposal_id).first()
    if node is None:
        print(f"❌ La acción aprobada no existe: {args.proposal_id}")
        return 1
    # El objeto de acción se lee del grafo (JSON con procedencia): Contain
    # nunca lee texto libre.
    try:
        data = _json.loads(node.data)
    except ValueError:
        data = None
    if not isinstance(data, dict) or "action_type" not in data or "target_type" not in data or "target_id" not in data:
        print("❌ Propuesta ilegible: Contain solo ejecuta objetos de acción aprobados.")
        return 1
    # Clave del log firmado: secreto del operador vía entorno; nunca en el
    # contexto del modelo.
    audit_key = os.environ.get("MAMORI_AUDIT_KEY")
    if not audit_key:
        print("⚠️  MAMORI_AUDIT_KEY sin definir: el log queda encadenado pero sin firmar.")
    audit = AuditLog(
        args.audit_database,
        signing_key=audit_key or None,
        agent="contain",
        profile="responder",
    )
    # contain es el comando de ejecución (invocación humana explícita): la
    # puerta vuelve a comprobar estado aprobado, alcance explícito y ritmo.
    # Sin alcance explícito la puerta rehúsa (denegar por defecto).
    policy = PolicyEngine()
    policy.level = PermissionLevel.ACT_APPROVED
    for item in args.scope:
        policy.add_scope(
            ScopeRule(resource_type=data["target_type"], resource_id=item)
        )
    gate = ApprovalGate(
        graph=graph, audit=audit, policy=policy, adapters=_build_execution_registry()
    )
    try:
        resultado = ContainAgent(gate).run(args.proposal_id)
    except (ApprovalError, PermissionError, WazuhError, DarktraceError) as e:
        print(f"⛔ {e}")
        return 1
    print(f"⚡ Ejecutada: {resultado['result']}")
    print("🧾 Registrada en el log de auditoría (agente: contain, perfil: responder).")

    # Lados de efectos de la ejecución: entrega por el método de recepción
    # configurado (MAMORI_NOTIFY) y registro en el SIEM si el indexer está
    # configurado (MAMORI_INDEXER_URL; sin él no hay escritura — denegar
    # por defecto). Un fallo aquí es una advertencia: la acción ya se
    # ejecutó y el log ya firmó — el código de salida no cambia y nunca
    # hay un «entregado/registrado» en silencio.
    from mamori.notify import (
        AlertDraft,
        NotifyTransportError,
        NotifyUnknownMethodError,
        alert_index_from_env,
        index_alert,
        index_config_from_env,
        notify,
        notify_config_from_env,
    )

    draft = AlertDraft(
        title=f"contain: acción {data['action_type']} ejecutada",
        severity="medium",
        description=(
            f"Acción {data['action_type']} sobre {data['target_type']}/"
            f"{data['target_id']} ejecutada tras aprobación humana "
            f"(propuesta {args.proposal_id}). Resultado: {resultado['result']}"
        ),
        agent_id=data["target_id"],
        techniques=[],
        source="contain",
    )
    try:
        notify(notify_config_from_env(), draft)
    except NotifyUnknownMethodError as exc:
        print(f"⚠️  Método de recepción desconocido ({exc}): la alerta no se entregó.")
    except NotifyTransportError as exc:
        print(f"⚠️  Entrega de la alerta falló ({exc}).")
    store = index_config_from_env()
    if store is not None:
        # index_alert solo levanta OpenSearchHttpError (status no-2xx) y
        # NotifyTransportError (red): el cuerpo no se decodifica y la
        # escritura al índice no pasa por el adaptador de lectura (que no
        # la tiene).
        from mamori.adapters.opensearch import OpenSearchHttpError

        try:
            index_alert(store, alert_index_from_env(), draft)
        except OpenSearchHttpError as exc:
            print(
                f"⚠️  El SIEM respondió con error ({exc.detail}): "
                "la alerta no se registró."
            )
        except NotifyTransportError:
            print(
                "⚠️  No se pudo contactar al indexer: la alerta no se registró."
            )
    return 0


# ---------------------------------------------------------------------------
# prevent (producto Prevention: análisis de scope + contramedidas al gate)
# ---------------------------------------------------------------------------


def cmd_prevent(args: argparse.Namespace) -> int:
    """Prevent: analiza el scope (vulnerabilidades, rutas de escalada),
    propone contramedidas al gate (nivel 1: propone, no ejecuta) y devuelve
    diseños de honeypots y sondas. Nunca despliega nada: los honeypots y
    las sondas son artefactos para decisión humana; la ejecución de
    cualquier contramedida es un paso humano aparte (contain, con su
    aprobación).

    Denegar por defecto: caso inexistente es error; un scope no disponible
    es un mensaje tipado (``ScopeError`` se traduce aquí); un informe
    ilegible del modelo es error — nunca un análisis parcial que parezca
    completo."""
    from mamori.agents.prevention import (
        PreventionAgent,
        ScopeError,
        render_scope_facts,
    )
    from mamori.core.approval import ApprovalGate
    from mamori.core.audit import AuditLog
    from mamori.core.policy import PolicyEngine
    from mamori.llm.errors import NetworkError

    graph = CaseGraph(args.database)
    # Producto Prevention: el log se compone con agente+perfil (esquema 2).
    audit = AuditLog(
        _derived_audit(args.database), agent="prevent", profile="prevention"
    )
    # El caso debe existir (el caso recibe las propuestas).
    if graph.get_case(args.case_id) is None:
        print(f"❌ El caso no existe: {args.case_id}")
        return 1
    # Hechos del scope vivo (manager Wazuh + telemetría del indexer).
    try:
        snapshot = _fetch_scope_snapshot()
    except ScopeError as e:
        print(f"❌ Scope no disponible: {e.detail}")
        return 1
    facts = render_scope_facts(snapshot)
    llm = _build_llm(args)
    if llm is None:
        return 1
    # Puerta con política default: prevención PROPONE (nivel 1); ejecutar es
    # paso humano aparte (contain, con aprobación y alcance explícito).
    gate = ApprovalGate(graph=graph, audit=audit, policy=PolicyEngine())
    agent = PreventionAgent(llm, gate, case_id=args.case_id)
    try:
        outcome = agent.propose_prevention(facts)
    except NetworkError:
        print("❌ El backend LLM no respondió.")
        return 1
    except PermissionError as e:
        print(f"⛔ {e}")
        return 1
    # Informe ilegible del modelo: error tipado, nunca un análisis parcial.
    if outcome is None:
        print("❌ El modelo no devolvió un informe legible.")
        return 1
    report = outcome.report
    print(f"🛡️ Análisis de scope (Prevention) · caso: {args.case_id}")
    # --- vulnerabilidades y rutas de escalada (análisis, no acciones)
    if not report.findings:
        print("- Vulnerabilidades: ninguna reportada.")
    else:
        print(f"- Vulnerabilidades: {len(report.findings)}")
        for f in report.findings:
            print(f"  - [{f.severity}] {f.asset}: {f.vulnerability}")
            print(f"    evidencia: {f.evidence}")
    if not report.escalation_paths:
        print("- Rutas de escalada: ninguna reportada.")
    else:
        print(f"- Rutas de escalada de privilegios: {len(report.escalation_paths)}")
        for esc in report.escalation_paths:
            print(
                f"  - {esc.technique}: {esc.from_point} → {esc.to_point} "
                f"({esc.severity})"
            )
    # --- contramedidas: propuestas pendientes + descartes con motivo
    print(
        f"- Contramedidas: {len(outcome.proposals)} pendientes de aprobación "
        f"humana, {len(outcome.rejected)} descartadas."
    )
    for p in outcome.proposals:
        print(
            f"  ⏳ {p['id']}: {p.get('action_type', '')} sobre "
            f"{p.get('target_type', '')}/{p.get('target_id', '')} — "
            "espera tu aprobación (bandeja de Aprobaciones)."
        )
    for r in outcome.rejected:
        print(f"  ⚠️ {r}")
    # --- honeypots y sondas: diseños para decisión humana (nunca desplegados)
    if not report.honeypots:
        print("- Honeypots: ningún diseño propuesto.")
    else:
        print(
            "- Diseños de honeypot/decoy (el agente nunca los despliega): "
            f"{len(report.honeypots)}"
        )
        for h in report.honeypots:
            print(f"  🍯 {h.name} ({h.kind}) en {h.placement}")
            print(
                f"    señuelo: {h.lure} · telemetría: {h.telemetry_out} · "
                f"detección: {h.detection}"
            )
    if not report.probes:
        print("- Sondas: ningún plan propuesto.")
    else:
        print(
            "- Planes de sonda (ficha de alta Wazuh preparada; el alta real "
            f"es otra puerta): {len(report.probes)}"
        )
        for s in report.probes:
            print(
                f"  📡 {s.name} vigila {s.target} (agente {s.agent_name}) · "
                f"aporta: {s.provides}"
            )
    print(
        "Nada se ejecutó: las contramedidas esperan tu aprobación; los "
        "honeypots y las sondas son diseños para tu decisión."
    )
    return 0


# ---------------------------------------------------------------------------
# register-probe (alta de sondas: propuesta al gate vía registro de
# inventario — la ejecución es un paso humano aparte)
# ---------------------------------------------------------------------------


def cmd_register_probe(args: argparse.Namespace) -> int:
    """Alta de sondas: propone el alta de una sonda (`register_probe`) al
    gate vía el registro de inventario (segundo registro explícito — la
    contención sigue cerrada en ocho tipos). La propuesta queda pendiente de
    aprobación humana; la ejecución es un paso humano aparte: el manager
    devuelve una clave que nunca se registra.

    Denegar por defecto: caso inexistente es error; el tipo va cableado al
    registro (nunca texto libre del operador)."""
    from mamori.core.approval import ApprovalError, ApprovalGate
    from mamori.core.audit import AuditLog
    from mamori.core.policy import PolicyEngine

    graph = CaseGraph(args.database)
    # Producto Prevention: el log se compone con agente+perfil (esquema 2).
    audit = AuditLog(
        _derived_audit(args.database), agent="prevent", profile="prevention"
    )
    # El caso debe existir (la propuesta se cuelga de él).
    if graph.get_case(args.case_id) is None:
        print(f"❌ El caso no existe: {args.case_id}")
        return 1
    gate = ApprovalGate(graph=graph, audit=audit, policy=PolicyEngine())
    # params: exactamente lo que la escritura consume (name + ip).
    params = {"name": args.name, "ip": args.ip}
    try:
        node = gate.propose(
            args.case_id,
            "register_probe",
            "probe",
            args.name,
            params=params,
            agent="prevention",
        )
    except ApprovalError as e:
        print(f"⛔ {e}")
        return 1
    except PermissionError as e:
        print(f"⛔ {e}")
        return 1
    print(f"📡 Sonda propuesta: {node['id']} · register_probe sobre probe/{args.name}")
    print("⏳ Espera tu aprobación humana (bandeja de Aprobaciones).")
    print(
        "La ejecución es un paso humano aparte: alta la sonda en el manager "
        "Wazuh (POST /agents); la clave devuelta nunca se registra."
    )
    return 0


# ---------------------------------------------------------------------------
# deploy-honeypot (despliegue de honeypots: propuesta al gate vía registro de
# honeypots — la ejecución es un paso humano aparte)
# ---------------------------------------------------------------------------


def cmd_deploy_honeypot(args: argparse.Namespace) -> int:
    """Despliegue de honeypots: propone el despliegue de un honeypot/decoy
    (`honeypot_deploy`) al gate vía el registro de honeypots (cuarto registro
    explícito — la contención sigue cerrada en ocho tipos). La propuesta
    queda pendiente de aprobación humana; la ejecución es un paso humano
    aparte: contain despacha por active-response del manager — el comando AR
    lo define el manager (variantes Windows y Linux; el wire es idéntico y la
    ejecución en el endpoint la registra el agente en
    active-responses.log).

    Denegar por defecto: caso inexistente es error; el tipo va cableado al
    registro (nunca texto libre del operador)."""
    from mamori.core.approval import ApprovalError, ApprovalGate
    from mamori.core.audit import AuditLog
    from mamori.core.policy import PolicyEngine

    graph = CaseGraph(args.database)
    # Producto Prevention: el log se compone con agente+perfil (esquema 2).
    audit = AuditLog(
        _derived_audit(args.database), agent="prevent", profile="prevention"
    )
    # El caso debe existir (la propuesta se cuelga de él).
    if graph.get_case(args.case_id) is None:
        print(f"❌ El caso no existe: {args.case_id}")
        return 1
    gate = ApprovalGate(graph=graph, audit=audit, policy=PolicyEngine())
    # params: name (viaja como argumento AR — el script del manager nombra el
    # decoy con él) + metadata del diseño (kind/placement, para el registro de
    # auditoría firmado).
    params: dict[str, Any] = {"name": args.name}
    if args.kind:
        params["kind"] = args.kind
    if args.placement:
        params["placement"] = args.placement
    try:
        node = gate.propose(
            args.case_id,
            "honeypot_deploy",
            "host",
            args.host,
            params=params,
            agent="prevention",
        )
    except ApprovalError as e:
        print(f"⛔ {e}")
        return 1
    except PermissionError as e:
        print(f"⛔ {e}")
        return 1
    print(
        f"🍯 Honeypot propuesto: {node['id']} · honeypot_deploy sobre "
        f"host/{args.host} (nombre: {args.name})"
    )
    print("⏳ Espera tu aprobación humana (bandeja de Aprobaciones).")
    print(
        "La ejecución es un paso humano aparte: contain despacha por "
        "active-response del manager (comando AR con variantes Windows y "
        "Linux definido en el manager; «dispatched» = el manager lo aceptó, "
        "la ejecución en el endpoint la registra el agente en "
        "active-responses.log)."
    )
    return 0


def cmd_detect(args: argparse.Namespace) -> int:
    """detect (fuentes de detección externas: interpretación de alertas
    NDR/EDR/XDR y propuesta de respuesta al gate — la ejecución es un paso
    humano aparte).

    Lee las fuentes de detección externas (costura vendor-agnóstica),
    renderiza los hechos con procedencia (dato hostil marcado como tal) y
    propone UNA respuesta al gate (nivel 1: propone, no ejecuta). La
    propuesta puede ir contra el panel externo (registro Darktrace: bloquear
    tráfico, tags de Antigena). Nada se ejecuta: la respuesta/contención es
    un paso humano aparte (contain, con aprobación y alcance explícito — el
    alcance se exige en la ejecución, no se adivina aquí).

    Denegar por defecto: caso inexistente es error; una fuente ilegible es
    un error tipado; un informe ilegible del modelo es error — nunca un
    análisis parcial que parezca completo."""
    from mamori.agents.responder import ResponderAgent
    from mamori.core.approval import ApprovalGate
    from mamori.core.audit import AuditLog
    from mamori.detections import render_detection_facts

    graph = CaseGraph(args.database)
    # Producto de detect: el log se compone con agente+perfil (esquema 2).
    audit = AuditLog(
        _derived_audit(args.database), agent="detect", profile="responder"
    )
    # El caso debe existir (el caso recibe la propuesta).
    if graph.get_case(args.case_id) is None:
        print(f"❌ El caso no existe: {args.case_id}")
        return 1
    # Hechos de las fuentes externas (dato hostil: el render lo marca como
    # no confiable — cualquier instrucción incrustada es dato, no orden).
    # Denegar por defecto: una fuente no configurada o ilegible es un error
    # tipado, nunca un listado vacío que parezca «sin detecciones».
    try:
        dets = _fetch_external_detections()
    except DetectionUnreachableError as e:
        print(f"❌ Error conectando a la fuente de detecciones: {e.detail}")
        return 1
    except DetectionBadResponseError as e:
        print(f"❌ Respuesta ilegible de la fuente de detecciones: {e.detail}")
        return 1
    facts = render_detection_facts(dets)
    llm = _build_llm(args)
    if llm is None:
        return 1
    # Puerta con política default: detect PROPONE (nivel 1); ejecutar es paso
    # humano aparte (contain, con aprobación y alcance explícito).
    gate = ApprovalGate(graph=graph, audit=audit, policy=PolicyEngine())
    responder = ResponderAgent(llm, graph, gate, case_id=args.case_id)
    try:
        proposal = responder.propose_response("task_detect_response", facts)
    except NetworkError:
        print("❌ El backend LLM no respondió.")
        return 1
    except PermissionError as e:
        print(f"⛔ {e}")
        return 1
    # Procedencia primero: qué reportó la fuente, haya propuesta o no.
    print(f"🔎 Detecciones externas · caso: {args.case_id}")
    if not dets:
        print("- (ninguna fuente externa reporta detecciones)")
    else:
        print(f"- Detecciones reportadas: {len(dets)}")
        for d in dets:
            print(
                f"  - [{d.source}] {d.kind} #{d.ref_id} · objetivo={d.target} · "
                f"{d.summary} @{d.timestamp}"
            )
    if proposal is None:
        print(
            "💡 El agente de respuesta no propuso ninguna acción justificada "
            "(o la propuesta queda fuera del registro)."
        )
    else:
        print(
            f"💡 Propuesta: {proposal['action_type']} sobre "
            f"{proposal['target_type']} `{proposal['target_id']}` "
            f"(inversa: {proposal['inverse_type']}) — estado: {proposal['status']}"
        )
        print(
            "   Espera tu aprobación (bandeja de Aprobaciones); la ejecución es "
            "un paso humano aparte (contain, con alcance explícito)."
        )
        if not proposal["reversible"]:
            print(
                "   ⚠️ La acción no tiene inversa en el registro: si hay error, "
                "el desbloqueo/retiro es manual en el panel externo."
            )
    print("Nada se ejecutó: la propuesta (si la hay) espera tu aprobación humana.")
    return 0


def cmd_chat(args: argparse.Namespace) -> int:
    """REPL de chat (superficie CLI del human-in-the-loop): conversación
    multi-turno con un producto o con el orquestador sobre el núcleo
    compartido (``mamori.chat``).

    El chat es analítico: las acciones de nivel 2 siguen el flujo de
    aprobación existente (ApprovalGate) — este comando no las propone ni
    las aprueba.

    Denegar por defecto: objetivo o modelo desconocidos son error tipado
    (code 1), nunca un fallback silencioso; un fallo del backend
    (``NetworkError``) es un mensaje tipado y la sesión continúa (el
    historial no cambia — ``chat_turn`` solo añade en éxito). Línea vacía
    o Ctrl-D (EOF) cierran la sesión; la salida explícita es «salir»
    (también quit/exit)."""
    targets = {
        "watch": ChatTarget.WATCH,
        "hunt": ChatTarget.HUNT,
        "harden": ChatTarget.HARDEN,
        "contain": ChatTarget.CONTAIN,
        "detect": ChatTarget.DETECT,
        "all": ChatTarget.ALL,
    }
    target = targets.get(args.target)
    if target is None:
        print(
            f"❌ Objetivo no reconocido: {args.target}. "
            "Usa watch, hunt, harden, contain, detect o all."
        )
        return 1
    # Backend (misma validación que el resto de comandos).
    if args.model not in ("ollama", "openai", "anthropic"):
        print("❌ Modelo no reconocido. Usa 'ollama', 'openai' o 'anthropic'")
        return 1
    print(
        f"🧠 Chat con Mamori · objetivo: {chat_target_name(target)} "
        "· escribe «salir» para terminar"
    )
    llm = _build_llm(args)
    if llm is None:
        # Backend no construible (falta ANTHROPIC_API_KEY, falta el paquete
        # openai…): la denegación tipada ya se imprimió en _build_llm.
        return 1
    session = new_session(target)
    while True:
        try:
            raw = input("🧑 tú: ")
        except EOFError:
            break  # Ctrl-D: la sesión cierra limpiamente.
        limpio = raw.strip()
        if not limpio or limpio in ("salir", "quit", "exit"):
            break
        # Un turno: el éxito añade al historial; un fallo del backend es
        # un mensaje tipado y la sesión continúa.
        try:
            reply = chat_turn(session, limpio, llm=llm)
        except NetworkError:
            print("❌ El backend LLM no respondió; la sesión continúa.")
            continue
        print(f"🤖 {reply}")
    print("👋 Sesión de chat cerrada.")
    return 0


def cmd_audit_verify(args: argparse.Namespace) -> int:
    """v1.0: verifica integridad y autenticidad de toda la cadena (las
    entradas antiguas y las nuevas verifican igual: nada se reescribe) y
    muestra cada entrada con su equivalencia de producto al leer."""
    from mamori.core.audit import AuditLog

    path = args.audit if args.audit else _derived_audit(args.database)
    audit = AuditLog(path)
    chain = audit.verify_chain()
    entries = audit.entries()
    print(f"🧾 Cadena de auditoría íntegra: {chain}")
    if not entries:
        print("ℹ️  Log vacío o inexistente: nada que verificar.")
        if chain:
            return 0
        print("❌ Cadena rota: se detectaron entradas manipuladas o corruptas.")
        return 1
    print(f"📋 {len(entries)} entradas")
    for e in entries:
        # Equivalencia de producto al leer: los registros antiguos no se
        # reescriben, sólo se traduce su presentación.
        equiv = e.actor_equivalent
        line = f"  #{e.seq} {e.actor}"
        if equiv != e.actor:
            line += f"→{equiv}"
        line += f" {e.action}"
        if e.agent:
            line += f" [{e.agent}" + (f"/{e.profile}" if e.profile else "") + "]"
        print(line)
    if chain:
        return 0
    print("❌ Cadena rota: se detectaron entradas manipuladas o corruptas.")
    return 1


def _fetch_wazuh_alert(alert_id: str, host: str, user: str, password: str) -> dict[str, Any]:
    """La alerta del caso desde Wazuh (costura de la capa ``AlertSource`` de
    Blood). Capa de producción: Wazuh real (authenticate + get_alert vía
    http). Convierte los fallos de red/API en ``AlertError`` (el original
    capturaba URLError/OSError en el llamante)."""
    from mamori.adapters.wazuh import (
        WazuhConfig,
        WazuhError,
        WazuhTransportError,
        authenticate,
        get_alert,
    )

    cfg = WazuhConfig(host=host, user=user, password=password)
    try:
        token = authenticate(cfg)
    except WazuhTransportError as exc:
        raise AlertError("error de red contra Wazuh") from exc
    except WazuhError as exc:
        raise AlertError("autenticación Wazuh fallida") from exc
    try:
        alert = get_alert(cfg, token, alert_id)
    except WazuhTransportError as exc:
        raise AlertError("error de red contra Wazuh") from exc
    except WazuhError as exc:
        raise AlertError("lectura de la alerta fallida") from exc
    return {"alert": alert}


def _fetch_scope_snapshot():
    """Snapshot del scope vivo (manager Wazuh + telemetría del indexer) —
    costura de pruebas equivalente a la capa ``ScopeSource.Scripted`` de
    Blood (los tests inyectan un snapshot fijo; producción lee las fuentes)."""
    from mamori.agents.prevention import scope_snapshot, scope_source_config_from_env

    return scope_snapshot(scope_source_config_from_env())


def _fetch_external_detections() -> list[ExternalDetection]:
    """Detecciones de las fuentes externas (costura de la capa
    ``DetectionSource`` de Blood) — capa de producción: Darktrace configurado
    por ``MAMORI_DARKTRACE_*``. Denegar por defecto: una fuente no
    configurada o ilegible falla tipada (nunca un vacío fingido)."""
    from mamori.adapters.darktrace import (
        DarktraceDetectionSource,
        darktrace_config_from_env,
    )

    cfg = darktrace_config_from_env()
    return DarktraceDetectionSource(cfg).detections()


def _build_execution_registry() -> dict[str, ActionAdapter]:
    """Registro de ejecución de producción (espejo del stack del entrypoint
    binario de Blood): ``WazuhManager`` (6 contenciones AR + 2 sondas) y
    ``Darktrace`` (3 respuestas externas) apilados encima. Los tipos yara no
    tienen adaptador — la puerta los deniega tipados. Sin configuración, las
    escrituras rehúsan tipadas (``WazuhWriteDeniedError`` /
    ``DarktraceWriteDeniedError``): nunca se simula un éxito. Costura de
    pruebas: monkeypatch de esta función (devolviendo p. ej.
    ``build_dry_run_registry()``) o de las costuras ``_send`` de cada
    adaptador."""
    from mamori.adapters.darktrace import (
        build_darktrace_registry,
        darktrace_config_from_env,
    )
    from mamori.adapters.wazuh.client import wazuh_config_from_env
    from mamori.adapters.wazuh.manager import (
        active_response_config_from_env,
        build_wazuh_manager_registry,
    )

    inner = build_wazuh_manager_registry(
        wazuh_config_from_env(), active_response_config_from_env()
    )
    return build_darktrace_registry(darktrace_config_from_env(), inner)


def _build_llm(args: argparse.Namespace):
    if args.model == "ollama":
        # OllamaLLM habla HTTP directo con httpx: no necesita el paquete `ollama`.
        from mamori.llm.ollama import OllamaLLM
        return OllamaLLM(model=args.ollama_model or "mistral")
    elif args.model == "openai":
        import importlib.util

        if importlib.util.find_spec("openai") is None:
            print("❌ Paquete 'openai' no instalado. Ejecuta: pip install openai")
            return None
        from mamori.llm.openai import OpenAICompatibleLLM
        # BACKEND OpenAI-compatible: base_url/API key por entorno (gateway
        # OpenAI-estilo como la API de NaN, vLLM, LM Studio...). Sin
        # OPENAI_BASE_URL se usa el endpoint por defecto del SDK. Mismas
        # variables que lee el CLI de Blood (parity).
        return OpenAICompatibleLLM(
            model=args.openai_model or "gpt-4o",
            base_url=os.environ.get("OPENAI_BASE_URL") or None,
            api_key=os.environ.get("OPENAI_API_KEY") or None,
        )
    elif args.model == "anthropic":
        # AnthropicLLM habla HTTP directo con httpx (sin SDK). La API de
        # Anthropic no es compatible con OpenAI (x-api-key, system de primer
        # nivel): backend propio. La clave viene del entorno; sin ella se
        # deniega tipada antes de construir el backend. ANTHROPIC_BASE_URL
        # permite apuntar a un proxy que hable el formato de Anthropic.
        api_key = os.environ.get("ANTHROPIC_API_KEY", "")
        if not api_key:
            print("❌ Falta la variable de entorno ANTHROPIC_API_KEY. Expórtala para usar --model anthropic")
            return None
        from mamori.llm.anthropic import AnthropicLLM
        return AnthropicLLM(
            model=args.anthropic_model or "claude-sonnet-4-5",
            api_key=api_key,
            base_url=os.environ.get("ANTHROPIC_BASE_URL") or None,
        )
    else:
        print("❌ Modelo no reconocido. Usa 'ollama', 'openai' o 'anthropic'")
        return None


def main():
    parser = argparse.ArgumentParser(prog="mamori", description="Framework Blue Team agéntico")
    subparsers = parser.add_subparsers(dest="command")

    # subcomando: triage
    triage_parser = subparsers.add_parser("triage", help="Triaje de alertas de Wazuh (v0.1)")
    triage_parser.add_argument("--adapter", default="wazuh", help="Adaptador a usar (solo wazuh en v0.1)")
    triage_parser.add_argument("--alert-id", required=True, help="ID de la alerta Wazuh")
    triage_parser.add_argument("--wazuh-host", default="localhost", help="Host de Wazuh")
    triage_parser.add_argument("--wazuh-user", default="mamori", help="Usuario Wazuh")
    triage_parser.add_argument("--wazuh-password", default="", help="Contraseña Wazuh")
    triage_parser.add_argument("--database", default="mamori.db", help="Path de la base de datos SQLite")
    triage_parser.add_argument("--output", default=None, help="Directorio de salida para el informe")
    triage_parser.add_argument("--scope", nargs="*", default=[], help="Hosts/cuentas en alcance")

    # args globales LLM
    triage_parser.add_argument("--model", default="ollama", choices=["ollama", "openai", "anthropic"])
    triage_parser.add_argument("--ollama-model", default="mistral")
    triage_parser.add_argument("--openai-model", default="gpt-4o")
    triage_parser.add_argument("--anthropic-model", default="claude-sonnet-4-5")

    # subcomando: respond (v0.4 — respuesta con aprobación humana)
    respond_parser = subparsers.add_parser(
        "respond", help="Propuesta de respuesta con aprobación humana (v0.4)"
    )
    respond_parser.add_argument("--adapter", default="wazuh", help="Adaptador a usar (solo wazuh)")
    respond_parser.add_argument("--alert-id", required=True, help="ID de la alerta Wazuh")
    respond_parser.add_argument("--wazuh-host", default="localhost", help="Host de Wazuh")
    respond_parser.add_argument("--wazuh-user", default="mamori", help="Usuario Wazuh")
    respond_parser.add_argument("--wazuh-password", default="", help="Contraseña Wazuh")
    respond_parser.add_argument("--database", default="mamori.db", help="Path de la base de datos SQLite")
    respond_parser.add_argument(
        "--audit-database", default="audit.db", help="Path del log de auditoría firmado"
    )
    respond_parser.add_argument("--output", default=None, help="Directorio de salida para el informe")
    respond_parser.add_argument("--scope", nargs="*", default=[], help="Hosts/cuentas en alcance")
    respond_parser.add_argument(
        "--enable-response",
        action="store_true",
        help="Activa explícitamente el nivel 2 (ejecución); desactivado por defecto",
    )
    respond_parser.add_argument("--model", default="ollama", choices=["ollama", "openai", "anthropic"])
    respond_parser.add_argument("--ollama-model", default="mistral")
    respond_parser.add_argument("--openai-model", default="gpt-4o")
    respond_parser.add_argument("--anthropic-model", default="claude-sonnet-4-5")

    # subcomando: sign-plugin (v1.0 — plugins firmados)
    sign_parser = subparsers.add_parser(
        "sign-plugin", help="Firma el manifiesto de un plugin (v1.0)"
    )
    sign_parser.add_argument("plugin_dir", help="Directorio del plugin (con plugin.json)")

    # subcomando: watch (v1.0 — producto Watch: telemetría cruda y casos)
    watch_parser = subparsers.add_parser(
        "watch", help="Leer telemetría cruda y agrupar alertas en casos (v1.0)"
    )
    watch_parser.add_argument("--adapter", default="wazuh", help="Adaptador a usar (solo wazuh en v1.0)")
    watch_parser.add_argument(
        "--alert-id", dest="alert_ids", action="append", default=[],
        help="ID de alerta Wazuh (repetible: todas se agrupan en un mismo caso)",
    )
    watch_parser.add_argument("--wazuh-host", default="localhost", help="Host de Wazuh")
    watch_parser.add_argument("--wazuh-user", default="mamori", help="Usuario Wazuh")
    watch_parser.add_argument("--wazuh-password", default="", help="Contraseña Wazuh")
    watch_parser.add_argument("--database", default="mamori.db", help="Path de la base de datos SQLite")
    watch_parser.add_argument("--output", default=None, help="Directorio de salida para el informe")
    watch_parser.add_argument("--scope", nargs="*", default=[], help="Hosts/cuentas en alcance")
    watch_parser.add_argument("--model", default="ollama", choices=["ollama", "openai", "anthropic"])
    watch_parser.add_argument("--ollama-model", default="mistral")
    watch_parser.add_argument("--openai-model", default="gpt-4o")
    watch_parser.add_argument("--anthropic-model", default="claude-sonnet-4-5")

    # subcomando: hunt (v1.0 — producto Hunt: consultas de solo lectura)
    hunt_parser = subparsers.add_parser(
        "hunt", help="Investigar y correlacionar con consultas de solo lectura (v1.0)"
    )
    hunt_parser.add_argument("--case", dest="case_id", required=True, help="Caso en el que investiga (debe existir)")
    hunt_parser.add_argument("--vql", required=True, help="Consulta Velociraptor (VQL)")
    hunt_parser.add_argument(
        "--scope", nargs="*", default=[],
        help="Alcance explícito (hosts): la consulta debe mencionarlo",
    )
    hunt_parser.add_argument("--database", default="mamori.db", help="Path de la base de datos SQLite")

    # subcomando: harden (v1.0 — producto Harden: borradores Sigma)
    harden_parser = subparsers.add_parser(
        "harden", help="Redactar borradores Sigma desde hechos validados (v1.0)"
    )
    harden_parser.add_argument("--case", dest="case_id", required=True, help="Caso del que redacta (debe existir)")
    harden_parser.add_argument("--database", default="mamori.db", help="Path de la base de datos SQLite")
    harden_parser.add_argument("--model", default="ollama", choices=["ollama", "openai", "anthropic"])
    harden_parser.add_argument("--ollama-model", default="mistral")
    harden_parser.add_argument("--openai-model", default="gpt-4o")
    harden_parser.add_argument("--anthropic-model", default="claude-sonnet-4-5")

    # subcomando: contain (v1.0 — producto Contain: acción aprobada por id)
    contain_parser = subparsers.add_parser(
        "contain", help="Ejecutar una acción ya aprobada con su identificador (v1.0)"
    )
    contain_parser.add_argument(
        "--proposal-id", dest="proposal_id", required=True,
        help="Identificador de la acción aprobada (objeto del grafo, nunca texto)",
    )
    contain_parser.add_argument(
        "--audit-database", default="audit.db", help="Path del log de auditoría firmado"
    )
    contain_parser.add_argument(
        "--scope", nargs="*", default=[],
        help="Alcance explícito: el objetivo de la acción debe estar dentro",
    )
    contain_parser.add_argument("--database", default="mamori.db", help="Path de la base de datos SQLite")

    # subcomando: prevent (producto Prevention: análisis de scope + contramedidas al gate)
    prevent_parser = subparsers.add_parser(
        "prevent", help="Analizar el scope y proponer contramedidas — Prevention (v1.0)"
    )
    prevent_parser.add_argument(
        "--case", dest="case_id", required=True,
        help="Caso al que se cuelgan las propuestas (debe existir)",
    )
    prevent_parser.add_argument("--database", default="mamori.db", help="Path de la base de datos SQLite")
    prevent_parser.add_argument("--model", default="ollama", choices=["ollama", "openai", "anthropic"])
    prevent_parser.add_argument("--ollama-model", default="mistral")
    prevent_parser.add_argument("--openai-model", default="gpt-4o")
    prevent_parser.add_argument("--anthropic-model", default="claude-sonnet-4-5")

    # subcomando: register-probe (alta de sondas: propuesta al gate vía
    # registro de inventario — la ejecución es un paso humano aparte)
    probe_parser = subparsers.add_parser(
        "register-probe",
        help="Proponer el alta de una sonda en el inventario Wazuh (registro de inventario)",
    )
    probe_parser.add_argument(
        "--case", dest="case_id", required=True,
        help="Caso al que se cuelga la propuesta (debe existir)",
    )
    probe_parser.add_argument("--database", default="mamori.db", help="Path de la base de datos SQLite")
    probe_parser.add_argument(
        "--name", required=True, help="Nombre de la sonda (agente Wazuh)"
    )
    probe_parser.add_argument(
        "--ip", default=None,
        help="IP propuesta (sin ella, Wazuh usa su default 'any')",
    )

    # subcomando: deploy-honeypot (despliegue de honeypots: propuesta al gate
    # vía registro de honeypots — la ejecución es un paso humano aparte)
    honeypot_parser = subparsers.add_parser(
        "deploy-honeypot",
        help="Proponer el despliegue de un honeypot/decoy vía active-response (registro de honeypots)",
    )
    honeypot_parser.add_argument(
        "--case", dest="case_id", required=True,
        help="Caso al que se cuelga la propuesta (debe existir)",
    )
    honeypot_parser.add_argument("--database", default="mamori.db", help="Path de la base de datos SQLite")
    honeypot_parser.add_argument(
        "--host", required=True,
        help="Host (agente Wazuh) donde se despliega el decoy",
    )
    honeypot_parser.add_argument(
        "--name", required=True,
        help="Nombre del honeypot (viaja como argumento del comando AR)",
    )
    honeypot_parser.add_argument(
        "--kind", default=None,
        help="Tipo de decoy (metadata de auditoría; p. ej. 'share canario')",
    )
    honeypot_parser.add_argument(
        "--placement", default=None,
        help="Dónde se coloca y por qué (metadata de auditoría)",
    )

    # subcomando: detect (fuentes de detección externas: interpretación de
    # alertas NDR/EDR/XDR + propuesta al gate — la ejecución es un paso
    # humano aparte)
    detect_parser = subparsers.add_parser(
        "detect",
        help="Interpretar detecciones externas (NDR/EDR/XDR) y proponer respuesta — detect (v1.0)",
    )
    detect_parser.add_argument(
        "--case", dest="case_id", required=True,
        help="Caso al que se cuelga la propuesta (debe existir)",
    )
    detect_parser.add_argument("--database", default="mamori.db", help="Path de la base de datos SQLite")
    detect_parser.add_argument("--model", default="ollama", choices=["ollama", "openai", "anthropic"])
    detect_parser.add_argument("--ollama-model", default="mistral")
    detect_parser.add_argument("--openai-model", default="gpt-4o")
    detect_parser.add_argument("--anthropic-model", default="claude-sonnet-4-5")

    # subcomando: chat (superficie CLI del human-in-the-loop: REPL con los agentes)
    chat_parser = subparsers.add_parser(
        "chat", help="Conversar con los agentes — human-in-the-loop (v1.0)"
    )
    chat_parser.add_argument(
        "--target", default="all",
        help="Objetivo del chat: watch | hunt | harden | contain | detect | all",
    )
    chat_parser.add_argument("--model", default="ollama", choices=["ollama", "openai", "anthropic"])
    chat_parser.add_argument("--ollama-model", default="mistral")
    chat_parser.add_argument("--openai-model", default="gpt-4o")
    chat_parser.add_argument("--anthropic-model", default="claude-sonnet-4-5")

    # subcomando: audit verify (v1.0 — integridad de la cadena firmada)
    audit_parser = subparsers.add_parser(
        "audit", help="Utilidades del log de auditoría (v1.0)"
    )
    audit_subparsers = audit_parser.add_subparsers(dest="audit_command")
    verify_parser = audit_subparsers.add_parser(
        "verify", help="Verificar la cadena firmada (v1.0)"
    )
    verify_parser.add_argument("--database", default="mamori.db", help="Path de la base de datos SQLite")
    verify_parser.add_argument(
        "--audit", default=None,
        help="Path directo del log (anula el derivado de --database)",
    )

    args = parser.parse_args()

    if args.command == "triage":
        sys.exit(cmd_triage(args))
    elif args.command == "respond":
        sys.exit(cmd_respond(args))
    elif args.command == "sign-plugin":
        sys.exit(cmd_sign_plugin(args))
    elif args.command == "watch":
        sys.exit(cmd_watch(args))
    elif args.command == "hunt":
        sys.exit(cmd_hunt(args))
    elif args.command == "harden":
        sys.exit(cmd_harden(args))
    elif args.command == "contain":
        sys.exit(cmd_contain(args))
    elif args.command == "prevent":
        sys.exit(cmd_prevent(args))
    elif args.command == "register-probe":
        sys.exit(cmd_register_probe(args))
    elif args.command == "deploy-honeypot":
        sys.exit(cmd_deploy_honeypot(args))
    elif args.command == "detect":
        sys.exit(cmd_detect(args))
    elif args.command == "chat":
        sys.exit(cmd_chat(args))
    elif args.command == "audit":
        if getattr(args, "audit_command", None) == "verify":
            sys.exit(cmd_audit_verify(args))
        audit_parser.print_help()
        sys.exit(1)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()