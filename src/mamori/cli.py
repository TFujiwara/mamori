"""CLI de Mamori."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any
from urllib.error import URLError

from mamori.core.case_graph import CaseGraph
from mamori.core.orchestrator import Orchestrator
from mamori.core.planner import Planner
from mamori.core.policy import PolicyEngine
from mamori.report.generator import ReportGenerator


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
    except (URLError, OSError) as e:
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
    from mamori.adapters.action import build_dry_run_registry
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
    except (URLError, OSError) as e:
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
    gate = ApprovalGate(case_graph, audit, policy, build_dry_run_registry())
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
        print("   Adaptador: dry-run (sin efectos reales); los adaptadores de "
              "EDR/firewall/identidad son integración de la organización.")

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
                            print(f"⚡ Ejecutada (dry-run): {result['result']}")
                        except (PermissionError, ApprovalError) as e:
                            print(f"⛔ Política bloqueó la ejecución: {e}")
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


def _fetch_wazuh_alert(alert_id: str, host: str, user: str, password: str) -> dict[str, Any]:
    from mamori.adapters.cliente import WazuhAdapter
    adapter = WazuhAdapter(host, user=user, password=password)
    alert = adapter.get_alert(alert_id)
    return {"alert": str(alert)}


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
        return OpenAICompatibleLLM(model=args.openai_model or "gpt-4o")
    else:
        print("❌ Modelo no reconocido. Usa 'ollama' o 'openai'")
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
    triage_parser.add_argument("--model", default="ollama", choices=["ollama", "openai"])
    triage_parser.add_argument("--ollama-model", default="mistral")
    triage_parser.add_argument("--openai-model", default="gpt-4o")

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
    respond_parser.add_argument("--model", default="ollama", choices=["ollama", "openai"])
    respond_parser.add_argument("--ollama-model", default="mistral")
    respond_parser.add_argument("--openai-model", default="gpt-4o")

    # subcomando: sign-plugin (v1.0 — plugins firmados)
    sign_parser = subparsers.add_parser(
        "sign-plugin", help="Firma el manifiesto de un plugin (v1.0)"
    )
    sign_parser.add_argument("plugin_dir", help="Directorio del plugin (con plugin.json)")

    args = parser.parse_args()

    if args.command == "triage":
        sys.exit(cmd_triage(args))
    elif args.command == "respond":
        sys.exit(cmd_respond(args))
    elif args.command == "sign-plugin":
        sys.exit(cmd_sign_plugin(args))
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()