"""Tests de los comandos de producto del CLI (v1.0), espejo de las pruebas
de producto de ``cli/cli_tests.blood``: watch, hunt, harden, contain y
audit verify. Sin red: adaptadores y LLM parcheados; SQLite en tmp.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from typing import Any

import pytest

from mamori.core.audit import AuditLog
from mamori.core.case_graph import (
    NODE_TYPE_ACTION,
    NODE_TYPE_ALERT,
    NODE_TYPE_ARTIFACT,
    NODE_TYPE_RULE,
    CaseGraph,
)
from mamori.detections import ExternalDetection
from mamori.llm.base import BaseLLM, LLMResult, Message
from mamori.report.mitre_data import MitreDataMissing

# ---------------------------------------------------------------------------
# Dobles de prueba
# ---------------------------------------------------------------------------


class _StubLLM(BaseLLM):
    """LLM de prueba con respuesta fija (espejo de LLM.Fixed de Blood)."""

    model = "stub-cli"

    def __init__(self, reply: str):
        self.reply = reply

    def chat(self, messages: list[Message]) -> LLMResult:
        return LLMResult(text=self.reply, tokens_used=10)

    def chat_stream(self, messages: list[Message]):
        yield self.reply


def _args(**kwargs: Any) -> argparse.Namespace:
    return argparse.Namespace(**kwargs)


def _corpus_missing(*_args: Any, **_kwargs: Any) -> Any:
    """Corpus sin aprovisionar: el informe sale «sin mapear» (determinista)."""
    raise MitreDataMissing("sin aprovisionar en el test")


WATCH_REPLY = "hallazgos de prueba"
HARDEN_REPLY = (
    "Aquí tienes la regla:\n```yaml\n"
    "title: Acceso directo a LSASS\n"
    "description: Detecta acceso directo a la memoria de LSASS\n"
    "author: tester\n"
    "date: 2026-12-29\n"
    "logsource:\n"
    "  category: process_creation\n"
    "  product: windows\n"
    "detection:\n"
    "  selection:\n"
    "    CommandLine|contains: 'sekurlsa'\n"
    "  condition: selection\n"
    "level: high\n"
    "```\n"
)
PROPOSE_JSON = (
    '```json\n{"action_type": "isolate_host", "target_type": "host", '
    '"target_id": "host-01", "params": {}}\n```'
)


@pytest.fixture
def no_corpus(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("mamori.report.mitre_data.corpus_default", _corpus_missing)


# ---------------------------------------------------------------------------
# watch
# ---------------------------------------------------------------------------


def test_watch_agrupa_alertas_en_un_caso_y_deja_rastro(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys, no_corpus
):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    monkeypatch.setattr(cli, "_fetch_wazuh_alert", lambda aid, h, u, p: {"alert": f"a-{aid}"})
    monkeypatch.setattr(cli, "_build_llm", lambda args: _StubLLM(WATCH_REPLY))
    r = cli.cmd_watch(
        _args(
            adapter="wazuh",
            alert_ids=["777", "888"],
            wazuh_host="localhost",
            wazuh_user="mamori",
            wazuh_password="",
            database=db,
            output=None,
            scope=["host-01"],
            model="ollama",
            ollama_model="mistral",
            openai_model="gpt-4o",
        )
    )
    assert r == 0
    out = capsys.readouterr().out
    assert "Caso abierto: case-777+888" in out
    # El caso existe en el grafo y las dos alertas quedaron agrupadas.
    graph = CaseGraph(db)
    assert graph.get_case("case-777+888") is not None
    # Auditoría: entrada de cierre con agente "watch" + perfil "reader"
    # (esquema 2) — el log deriva del grafo.
    audit = AuditLog(cli._derived_audit(db))
    entries = audit.entries()
    assert len(entries) == 1
    e0 = entries[0]
    assert e0.action == "close_case"
    assert e0.agent == "watch" and e0.profile == "reader"
    assert e0.schema == 2
    assert audit.verify_chain() is True


def test_watch_sin_alert_id_sale_1(capsys, tmp_path):
    from mamori import cli

    r = cli.cmd_watch(
        _args(
            adapter="wazuh",
            alert_ids=[],
            wazuh_host="localhost",
            wazuh_user="mamori",
            wazuh_password="",
            database=str(tmp_path / "nodes.db"),
            output=None,
            scope=[],
            model="ollama",
            ollama_model="mistral",
            openai_model="gpt-4o",
        )
    )
    assert r == 1
    assert "al menos un --alert-id" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# hunt
# ---------------------------------------------------------------------------


def _hunt_args(db: str, case_id: str, vql: str, scope: list[str]) -> argparse.Namespace:
    return _args(database=db, case_id=case_id, vql=vql, scope=scope)


def test_hunt_ejecuta_lectura_acotada_y_deja_rastro(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    graph = CaseGraph(db)
    graph.create_case("case-777", "Triaje de alerta", ["ws-01"])
    monkeypatch.setattr(
        cli,
        "_run_hunt_vql",
        lambda vql: {
            "rows": [{"os_hostname": "ws-01"}],
            "columns": ["os_hostname"],
            "logs": [],
        },
    )
    r = cli.cmd_hunt(
        _hunt_args(db, "case-777", "SELECT * FROM os_info() WHERE os_hostname = 'ws-01'", ["ws-01"])
    )
    assert r == 0
    assert "1 filas" in capsys.readouterr().out
    # Hallazgo en el grafo con procedencia (la consulta es la evidencia).
    arts = graph.query_nodes(node_type=NODE_TYPE_ARTIFACT)
    assert len(arts) == 1
    assert arts[0].source_agent == "hunt"
    assert "ws-01" in (arts[0].source_query or "")
    # Rastro en el log firmado: hunt_query con agente "hunt" (esquema 2).
    audit = AuditLog(cli._derived_audit(db))
    entries = audit.entries()
    assert len(entries) == 1
    assert entries[0].action == "hunt_query"
    assert entries[0].agent == "hunt" and entries[0].profile == "reader"
    assert entries[0].schema == 2


def test_hunt_deniega_consultas_que_pueden_tocar_el_endpoint(tmp_path, capsys):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-777", "Triaje de alerta", ["ws-01"])
    # VQL con efectos (hunt): puede tocar el endpoint → nivel 2 con
    # aprobación: no se ejecuta (denegar por defecto).
    r = cli.cmd_hunt(
        _hunt_args(
            db, "case-777", "SELECT * FROM hunt(artifacts='x') WHERE os_hostname = 'ws-01'", ["ws-01"]
        )
    )
    assert r == 1
    assert "nivel 2 con aprobación" in capsys.readouterr().out


def test_hunt_sin_alcance_explicito_no_ejecuta(tmp_path, capsys):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-777", "Triaje de alerta", [])
    # Solo lectura pero sin alcance: no está acotada → nivel 2.
    r = cli.cmd_hunt(_hunt_args(db, "case-777", "SELECT * FROM pslist()", []))
    assert r == 1
    assert "nivel 2 con aprobación" in capsys.readouterr().out


def test_hunt_con_caso_inexistente_sale_1(tmp_path, capsys):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-777", "Triaje de alerta", ["ws-01"])
    r = cli.cmd_hunt(_hunt_args(db, "case-fantasma", "SELECT * FROM pslist()", ["ws-01"]))
    assert r == 1
    assert "El caso no existe" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# harden
# ---------------------------------------------------------------------------


def _harden_args(db: str, case_id: str) -> argparse.Namespace:
    return _args(
        database=db, case_id=case_id, model="ollama",
        ollama_model="mistral", openai_model="gpt-4o",
    )


def test_harden_redacta_sigma_desde_hechos_validados(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    graph = CaseGraph(db)
    graph.create_case("case-777", "Triaje de alerta", [])
    # Hecho validado: objeto JSON con procedencia.
    node = graph.add_node(
        NODE_TYPE_ALERT, {"indicator": "mimikatz.exe", "source": "wazuh"},
        agent="reader", tool="wazuh",
    )
    graph.add_edge(node.id, "case-777", "evidencia de", agent="reader")
    monkeypatch.setattr(cli, "_build_llm", lambda args: _StubLLM(HARDEN_REPLY))
    r = cli.cmd_harden(_harden_args(db, "case-777"))
    assert r == 0
    out = capsys.readouterr().out
    assert "Borrador propuesto (status: test)" in out
    # El borrador queda en el grafo como regla (nada se despliega solo).
    assert len(graph.query_nodes(node_type=NODE_TYPE_RULE)) == 1
    # Rastro: draft_rule con agente "harden" (esquema 2).
    audit = AuditLog(cli._derived_audit(db))
    entries = audit.entries()
    assert len(entries) == 1
    assert entries[0].action == "draft_rule"
    assert entries[0].agent == "harden" and entries[0].profile == "engineer"
    assert entries[0].schema == 2


def test_harden_no_ve_telemetria_cruda(tmp_path, monkeypatch: pytest.MonkeyPatch, capsys):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    graph = CaseGraph(db)
    graph.create_case("case-777", "Triaje de alerta", [])
    # Telemetría cruda (prosa, no JSON): la guarda la descarta.
    graph.add_node(NODE_TYPE_ALERT, "mimikatz detectado en prod-web-server", agent="reader")
    monkeypatch.setattr(cli, "_build_llm", lambda args: _StubLLM(HARDEN_REPLY))
    r = cli.cmd_harden(_harden_args(db, "case-777"))
    assert r == 1
    assert "Sin hallazgos validados" in capsys.readouterr().out


def test_harden_con_caso_inexistente_sale_1(tmp_path, capsys):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-777", "Triaje de alerta", [])
    r = cli.cmd_harden(_harden_args(db, "case-fantasma"))
    assert r == 1
    assert "El caso no existe" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# contain (sobre un respond que propone y aprueba)
# ---------------------------------------------------------------------------


#: Variables de recepción de alertas y registro en el SIEM: los tests del
#: flujo contain las limpian (hermeticidad, espejo de Env.Empty de Blood).
_NOTIFY_ENV_VARS = (
    "MAMORI_NOTIFY",
    "MAMORI_WEBHOOK_URL",
    "MAMORI_SMTP_HOST",
    "MAMORI_SMTP_PORT",
    "MAMORI_MAIL_FROM",
    "MAMORI_MAIL_TO",
    "MAMORI_INDEXER_URL",
    "MAMORI_INDEXER_API_KEY",
    "MAMORI_INDEXER_INDEX",
)


def _respond_then_contain(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    approver: str,
    answer: str,
    env: dict[str, str] | None = None,
    propose_json: str = PROPOSE_JSON,
    dry_run: bool = True,
    scope: list[str] | None = None,
) -> tuple[int, int, str]:
    """Flujo respond (propuesta + decisión humana) → contain (ejecución).

    Devuelve (código de respond, código de contain, salida de contain).
    ``env`` fija variables de entorno adicionales tras la limpieza (p. ej.
    el indexer del SIEM para el lado de efectos de contain). ``propose_json``
    cambia la propuesta del mock (otro tipo de acción). ``dry_run`` (por
    defecto) fija el registro dry-run de la puerta; con ``False`` el contain
    ejecuta contra el registro de producción cableado del entorno. ``scope``
    fija el alcance explícito (default ``["host-01"]``).
    """
    from mamori import cli

    scope_items = scope or ["host-01"]
    db = str(tmp_path / "nodes.db")
    audit_db = str(tmp_path / "audit.db")
    monkeypatch.delenv("MAMORI_AUDIT_KEY", raising=False)
    for var in _NOTIFY_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    # Hermeticidad: el registro de producción lee el entorno — se limpia
    # antes de fijar el ``env`` del test.
    for var in (
        "MAMORI_WAZUH_HOST",
        "MAMORI_WAZUH_PORT",
        "MAMORI_WAZUH_USER",
        "MAMORI_WAZUH_PASSWORD",
        "MAMORI_AR_ISOLATE",
        "MAMORI_AR_UNISOLATE",
        "MAMORI_AR_BLOCK",
        "MAMORI_AR_UNBLOCK",
        "MAMORI_AR_DISABLE",
        "MAMORI_AR_ENABLE",
        "MAMORI_DARKTRACE_URL",
        "MAMORI_DARKTRACE_PUBLIC_TOKEN",
        "MAMORI_DARKTRACE_PRIVATE_TOKEN",
        "MAMORI_DARKTRACE_LOOKBACK",
    ):
        monkeypatch.delenv(var, raising=False)
    for key, value in (env or {}).items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(cli, "_fetch_wazuh_alert", lambda aid, h, u, p: {"alert": "a-777"})
    monkeypatch.setattr(cli, "_build_llm", lambda args: _StubLLM(propose_json))
    if dry_run:
        from mamori.adapters.action import build_dry_run_registry

        monkeypatch.setattr(cli, "_build_execution_registry", build_dry_run_registry)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    inputs = [approver]
    if approver.strip():
        inputs.append(answer)
    monkeypatch.setattr("builtins.input", lambda prompt="": inputs.pop(0))
    r1 = cli.cmd_respond(
        _args(
            adapter="wazuh",
            alert_id="777",
            wazuh_host="localhost",
            wazuh_user="mamori",
            wazuh_password="",
            database=db,
            audit_database=audit_db,
            output=None,
            scope=scope_items,
            enable_response=False,
            model="ollama",
            ollama_model="mistral",
            openai_model="gpt-4o",
        )
    )
    graph = CaseGraph(db)
    actions = graph.query_nodes(node_type=NODE_TYPE_ACTION)
    assert len(actions) == 1
    r2 = cli.cmd_contain(
        _args(
            database=db,
            audit_database=audit_db,
            proposal_id=actions[0].id,
            scope=scope_items,
        )
    )
    return r1, r2, ""


def test_contain_ejecuta_accion_aprobada_con_su_identificador(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    r1, r2, _ = _respond_then_contain(tmp_path, monkeypatch, "cristian", "y")
    out = capsys.readouterr().out  # respond + contain
    assert r1 == 0
    assert r2 == 0
    assert "Ejecutada:" in out
    # Auditoría: execute_action con agente "contain" + perfil "responder"
    # (esquema 2; las entradas antiguas del mismo log no se reescriben).
    audit = AuditLog(str(tmp_path / "audit.db"))
    entries = audit.entries()
    exec_entries = [e for e in entries if e.action == "execute_action"]
    assert len(exec_entries) == 1
    e = exec_entries[0]
    assert e.agent == "contain" and e.profile == "responder"
    assert e.schema == 2
    # Cadena mixta (respond antiguo + contain nuevo) verifica igual.
    assert audit.verify_chain() is True


def test_contain_niega_accion_no_aprobada(tmp_path, monkeypatch: pytest.MonkeyPatch, capsys):
    r1, r2, _ = _respond_then_contain(tmp_path, monkeypatch, "   ", "n")
    out = capsys.readouterr().out
    assert r1 == 0  # respond termina 0: la propuesta queda pendiente
    assert r2 == 1
    assert "solo se ejecutan acciones aprobadas" in out


def test_contain_con_identificador_inexistente_sale_1(tmp_path, monkeypatch: pytest.MonkeyPatch, capsys):
    from mamori import cli

    monkeypatch.delenv("MAMORI_AUDIT_KEY", raising=False)
    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-777", "Triaje", [])
    r = cli.cmd_contain(
        _args(
            database=db,
            audit_database=str(tmp_path / "audit.db"),
            proposal_id="no-existe",
            scope=[],
        )
    )
    assert r == 1
    assert "La acción aprobada no existe" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# contain → recepción de alertas (Notifier + registro en el SIEM)
# ---------------------------------------------------------------------------


def test_contain_notifica_la_ejecucion_y_fallo_de_entrega_es_advertencia(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import notify as notify_mod
    from mamori.notify import NotifyTransportError

    # Entrega por webhook que falla en el transporte (equivalente al
    # Stdio.BrokenPipe → Transport de Blood: en Python el stdout lo
    # captura capsys, la costura que falla es el transporte _send).
    def _sin_red(*_args: Any, **_kwargs: Any) -> Any:
        raise NotifyTransportError("sin red contra el webhook")

    monkeypatch.setattr(notify_mod, "_send", _sin_red)
    r1, r2, _ = _respond_then_contain(
        tmp_path,
        monkeypatch,
        "cristian",
        "y",
        env={
            "MAMORI_NOTIFY": "webhook",
            "MAMORI_WEBHOOK_URL": "http://hooks.local/abc",
        },
    )
    out = capsys.readouterr().out
    # La ejecución no cambia por el lado de efectos: código 0 y la acción
    # ejecutada...
    assert r1 == 0
    assert r2 == 0
    assert "Ejecutada:" in out
    # ...el fallo de entrega es advertencia, nunca un error que cambie el
    # resultado.
    assert "Entrega de la alerta falló" in out
    # El log firmado conserva la ejecución (execute_action).
    audit = AuditLog(str(tmp_path / "audit.db"))
    entries = audit.entries()
    assert any(e.action == "execute_action" for e in entries)


def test_contain_registra_la_alerta_en_el_siem_si_hay_indexer(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import notify as notify_mod

    requests: list[dict[str, Any]] = []

    class _StubSend:
        """Stub determinista del transporte: registra y responde 201."""

        def __call__(
            self,
            method: str,
            url: str,
            *,
            headers: dict[str, str] | None = None,
            body: str | None = None,
            timeout_s: float = 30.0,
            verify_ssl: bool = True,
        ) -> tuple[int, bytes]:
            requests.append({"method": method, "url": url, "body": body})
            return 201, b'{"ok":true}'

    monkeypatch.setattr(notify_mod, "_send", _StubSend())
    _r1, r2, _ = _respond_then_contain(
        tmp_path,
        monkeypatch,
        "cristian",
        "y",
        env={"MAMORI_INDEXER_URL": "http://opensearch.local:9200"},
    )
    out = capsys.readouterr().out
    assert r2 == 0
    # La alerta quedó registrada en el índice del indexer (POST _doc con
    # el borrador: source contain, la acción ejecutada).
    assert len(requests) == 1
    assert requests[0]["url"] == "http://opensearch.local:9200/mamori-alertas/_doc"
    body = requests[0]["body"] or ""
    assert "contain" in body
    assert "isolate_host" in body
    # Sin advertencia de registro (el indexer respondió 201).
    assert "no se registró" not in out


# ---------------------------------------------------------------------------
# contain → ejecución de producción (capa WazuhManager + Darktrace; espejo
# del stack del entrypoint binario de Blood): con configuración, la acción
# aprobada se despacha de verdad; sin ella, denegación tipada — nunca una
# simulación que parezca éxito.
# ---------------------------------------------------------------------------

# Propuestas del mock para los tests de ejecución de producción.
PROPOSE_YARA = (
    '```json\n{"action_type": "yara_scan", "target_type": "host", '
    '"target_id": "host-01", "params": {}}\n```'
)

PROPOSE_DARKTRACE = (
    '```json\n{"action_type": "darktrace_block_traffic", "target_type": "device", '
    '"target_id": "did-007", "params": {"action": "connection", '
    '"duration": "3600", "reason": "contencion mamori"}}\n```'
)


class _StubWazuhSend:
    """Stub determinista de la costura ``client._send`` (espejo de
    Client.Stub): rutas por (método, sufijo de URL) + registro de peticiones."""

    def __init__(self, routes: list[tuple[str, str, int, str]]) -> None:
        self.routes = routes
        self.requests: list[dict[str, Any]] = []

    def __call__(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        verify_ssl: bool = True,
    ) -> tuple[int, bytes]:
        self.requests.append(
            {"method": method, "url": url, "headers": headers, "json_body": json_body}
        )
        for m, suffix, status, body in self.routes:
            if method == m and url.endswith(suffix):
                return status, body.encode("utf-8")
        raise AssertionError(f"ruta no stubbeada: {method} {url}")


def test_cmd_contain_ejecuta_con_wazuh_de_produccion_si_hay_configuracion(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    """Con MAMORI_WAZUH_* la acción aprobada se despacha de verdad
    (PUT /active-response): resultado honesto «dispatched», solo lo que
    reportó el manager."""
    from mamori.adapters.wazuh import client as wazuh_client

    stub = _StubWazuhSend(
        [
            (
                "POST",
                "/security/user/auth",
                200,
                '{"data": {"token": "TOKEN123"}}',
            ),
            (
                "PUT",
                "/active-response",
                200,
                '{"message": "Command dispatched", "error": 0}',
            ),
        ]
    )
    monkeypatch.setattr(wazuh_client, "_send", stub)
    r1, r2, _ = _respond_then_contain(
        tmp_path,
        monkeypatch,
        "cristian",
        "y",
        env={
            "MAMORI_WAZUH_HOST": "wazuh.local",
            "MAMORI_WAZUH_USER": "soc",
            "MAMORI_WAZUH_PASSWORD": "s3cr3t",
        },
        dry_run=False,
    )
    out = capsys.readouterr().out  # respond + contain
    assert r1 == 0
    assert r2 == 0
    assert "Ejecutada:" in out
    assert "dispatched" in out
    # El despacho real: PUT /active-response con el comando AR default y el
    # agente objetivo (no una simulación).
    put = [r for r in stub.requests if r["method"] == "PUT"]
    assert len(put) == 1
    assert put[0]["url"].endswith("/active-response")
    body = put[0]["json_body"] or {}
    assert body["command"] == "host-isolation"
    assert body["agents_list"] == ["host-01"]


def test_cmd_contain_deniega_tipado_sin_configuracion_wazuh(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    """Sin MAMORI_WAZUH_HOST no hay camino hacia sistemas externos: la
    escritura rehúsa tipada (denegar por defecto), nunca se simula un éxito."""
    r1, r2, _ = _respond_then_contain(
        tmp_path, monkeypatch, "cristian", "y", dry_run=False
    )
    out = capsys.readouterr().out
    assert r1 == 0
    assert r2 == 1
    assert "manager Wazuh no configurado (MAMORI_WAZUH_HOST)" in out


def test_cmd_contain_deniega_yara_sin_adaptador(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    """yara no tiene endpoint de active-response en Wazuh (requiere un
    backend aparte): la puerta deniega tipada, igual que el NoAdapter de
    Blood."""
    r1, r2, _ = _respond_then_contain(
        tmp_path,
        monkeypatch,
        "cristian",
        "y",
        propose_json=PROPOSE_YARA,
        dry_run=False,
    )
    out = capsys.readouterr().out
    assert r1 == 0
    assert r2 == 1
    assert "no hay adaptador de acción registrado" in out
    assert "yara_scan" in out


def test_cmd_contain_ejecuta_darktrace_si_hay_configuracion(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    """La respuesta externa también se ejecuta por la capa de producción:
    POST /antigena/manual firmado contra el panel Darktrace."""
    from mamori.adapters import darktrace as dt

    captured: list[dict[str, Any]] = []

    def _stub_send(
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: str | None = None,
    ) -> tuple[int, bytes]:
        captured.append(
            {"method": method, "url": url, "headers": headers, "data": data}
        )
        return 200, b'{"codeid": "C-77", "message": "accepted"}'

    monkeypatch.setattr(dt, "_send", _stub_send)
    r1, r2, _ = _respond_then_contain(
        tmp_path,
        monkeypatch,
        "cristian",
        "y",
        env={
            "MAMORI_DARKTRACE_URL": "https://dt.test",
            "MAMORI_DARKTRACE_PUBLIC_TOKEN": "pub-test",
            "MAMORI_DARKTRACE_PRIVATE_TOKEN": "priv-test",
        },
        propose_json=PROPOSE_DARKTRACE,
        scope=["did-007"],
        dry_run=False,
    )
    out = capsys.readouterr().out
    assert r1 == 0
    assert r2 == 0
    assert "Ejecutada:" in out
    assert "accepted" in out
    assert len(captured) == 1
    assert captured[0]["method"] == "POST"
    assert captured[0]["url"].endswith("/antigena/manual")
    # La firma viaja (los KATs exactos viven en test_darktrace.py).
    headers = captured[0]["headers"] or {}
    assert "DTAPI-Signature" in headers
    body = captured[0]["data"] or ""
    assert "duration=3600" in body


# ---------------------------------------------------------------------------
# prevent (producto Prevention: análisis de scope + contramedidas al gate)
# ---------------------------------------------------------------------------

# Informe del modelo para los tests de cmd_prevent (las cinco secciones).
PREVENT_REPORT = """```json
{"findings": [{"asset": "prod-web", "vulnerability": "openssl desactualizado", "severity": "high", "evidence": "agente 001 reporta os.version 22.04"}],
 "escalation_paths": [{"technique": "T1068", "from_point": "usuario root en prod-web", "to_point": "control del host", "severity": "critical", "evidence": "usuario=root sin MFA"}],
 "countermeasures": [{"title": "Bloquear IP de ataque", "action_type": "block_indicator", "target_id": "10.0.0.66", "params": {"reason": "indicador activo"}, "reasoning": "la IP ataca prod-web"}],
 "honeypots": [{"name": "share-canario", "kind": "share", "placement": "segmento admin", "lure": "credenciales de admin falsas", "telemetry_out": "accesos al share al SIEM", "detection": "cualquier acceso autenticado es interaccion"}],
 "probes": [{"name": "sonda-admin-01", "target": "prod-web", "agent_name": "sonda-admin-01", "ip": null, "mac": null, "group": "sondas", "provides": "trafico del segmento admin"}]}
```"""


def _scripted_snapshot():
    """Snapshot fijo del scope (endpoint con identidad completa + un evento
    de software): los hechos que ve el modelo en los tests (espejo de
    ScopeSource.Scripted de Blood)."""
    from mamori.agents.prevention import ScopeEndpoint, ScopeSnapshot
    from mamori.telemetry import PackageEvent

    return ScopeSnapshot(
        endpoints=[
            ScopeEndpoint(
                agent_id="001",
                name="prod-web",
                status="active",
                user="root",
                ip="10.0.0.5",
                mac="aa:bb:cc:dd:ee:ff",
                os_name="Ubuntu",
                os_version="22.04",
                packages=[
                    PackageEvent(
                        agent_id="001",
                        action="install",
                        name="nginx",
                        version="1.24",
                        timestamp="2026-01-02T00:00:00Z",
                    )
                ],
            )
        ]
    )


def _prevent_args(db: str, case_id: str) -> argparse.Namespace:
    return _args(
        database=db,
        case_id=case_id,
        model="ollama",
        ollama_model="llama3",
        openai_model="gpt-4o-mini",
    )


def test_cmd_prevent_analiza_el_scope_y_propone_contramedidas_al_gate(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-p", "Objetivo de prueba", [])
    monkeypatch.setattr(cli, "_fetch_scope_snapshot", lambda: _scripted_snapshot())
    monkeypatch.setattr(cli, "_build_llm", lambda args: _StubLLM(PREVENT_REPORT))
    r = cli.cmd_prevent(_prevent_args(db, "case-p"))
    out = capsys.readouterr().out
    assert r == 0
    assert "Análisis de scope" in out
    # Hallazgos y rutas de escalada (el análisis cita la evidencia).
    assert "openssl desactualizado" in out
    assert "T1068" in out
    # Contramedida registrada → propuesta pendiente en el grafo.
    assert "block_indicator" in out
    assert "pendientes de aprobación humana" in out
    # Diseños (honeypot + sonda) como artefactos de decisión humana.
    assert "share-canario" in out
    assert "sonda-admin-01" in out
    assert "Nada se ejecutó" in out
    actions = CaseGraph(db).query_nodes(node_type=NODE_TYPE_ACTION)
    assert len(actions) == 1


def test_cmd_prevent_con_caso_inexistente_sale_1(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-p", "Objetivo de prueba", [])
    monkeypatch.setattr(cli, "_fetch_scope_snapshot", lambda: _scripted_snapshot())
    monkeypatch.setattr(cli, "_build_llm", lambda args: _StubLLM(PREVENT_REPORT))
    r = cli.cmd_prevent(_prevent_args(db, "fantasma"))
    assert r == 1
    assert "El caso no existe" in capsys.readouterr().out


def test_cmd_prevent_con_informe_ilegible_sale_1(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-p", "Objetivo de prueba", [])
    monkeypatch.setattr(cli, "_fetch_scope_snapshot", lambda: _scripted_snapshot())
    monkeypatch.setattr(cli, "_build_llm", lambda args: _StubLLM("basura sin json"))
    r = cli.cmd_prevent(_prevent_args(db, "case-p"))
    assert r == 1
    # Denegar por defecto: nunca un análisis parcial que parezca completo.
    assert "informe legible" in capsys.readouterr().out


def test_cmd_prevent_con_scope_no_disponible_sale_1(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import cli
    from mamori.agents.prevention import ScopeError

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-p", "Objetivo de prueba", [])

    def _scope_roto():
        raise ScopeError("scope no configurado: faltan MAMORI_WAZUH_HOST")

    monkeypatch.setattr(cli, "_fetch_scope_snapshot", _scope_roto)
    monkeypatch.setattr(cli, "_build_llm", lambda args: _StubLLM(PREVENT_REPORT))
    r = cli.cmd_prevent(_prevent_args(db, "case-p"))
    assert r == 1
    # Scope tipado traducido a mensaje (el llamante no ve el transporte).
    out = capsys.readouterr().out
    assert "Scope no disponible" in out
    assert "MAMORI_WAZUH_HOST" in out


# ---------------------------------------------------------------------------
# register-probe (alta de sondas: propuesta al gate vía registro de
# inventario — la ejecución es un paso humano aparte)
# ---------------------------------------------------------------------------


def test_cmd_register_probe_propone_el_alta_de_una_sonda_al_gate(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-p", "Objetivo de prueba", [])
    monkeypatch.delenv("MAMORI_AUDIT_KEY", raising=False)
    r = cli.cmd_register_probe(
        _args(database=db, case_id="case-p", name="sonda-admin-01", ip="10.0.0.99")
    )
    out = capsys.readouterr().out
    assert r == 0
    assert "Sonda propuesta" in out
    assert "register_probe" in out
    # La ejecución es un paso humano aparte: nada se ejecuta aquí.
    assert "aprobación humana" in out
    assert "POST /agents" in out
    # Una propuesta pendiente en el grafo (tipo acción).
    actions = CaseGraph(db).query_nodes(node_type=NODE_TYPE_ACTION)
    assert len(actions) == 1
    # El log firmado registró la propuesta (agente prevent/esquema 2).
    # El log se deriva del grafo: <database>.audit.db.
    audit = AuditLog(str(tmp_path / "nodes.db.audit.db"))
    entries = audit.entries()
    assert any(e.action == "propose_action" for e in entries)


def test_cmd_register_probe_con_caso_inexistente_sale_1(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-p", "Objetivo de prueba", [])
    monkeypatch.delenv("MAMORI_AUDIT_KEY", raising=False)
    r = cli.cmd_register_probe(
        _args(database=db, case_id="fantasma", name="sonda-admin-01", ip=None)
    )
    assert r == 1
    assert "El caso no existe" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# deploy-honeypot (despliegue de honeypots: propuesta al gate vía registro de
# honeypots — la ejecución es un paso humano aparte: contain despacha el
# comando AR del manager, con variantes Windows y Linux)
# ---------------------------------------------------------------------------

# Variables de entorno relevantes para la ejecución de honeypots (hermeticidad:
# el registro de producción lee el entorno — se limpian antes de fijar el env
# del test).
_HONEYPOT_ENV_VARS = (
    "MAMORI_WAZUH_HOST",
    "MAMORI_WAZUH_PORT",
    "MAMORI_WAZUH_USER",
    "MAMORI_WAZUH_PASSWORD",
    "MAMORI_AR_HONEYPOT_DEPLOY",
    "MAMORI_AR_HONEYPOT_RETIRE",
    "MAMORI_DARKTRACE_URL",
    "MAMORI_DARKTRACE_PUBLIC_TOKEN",
    "MAMORI_DARKTRACE_PRIVATE_TOKEN",
)


def _limpiar_env_honeypot(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in _HONEYPOT_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    for var in _NOTIFY_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.delenv("MAMORI_AUDIT_KEY", raising=False)


def _proponer_honeypot(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    case_id: str = "case-p",
    host: str = "host-01",
    name: str = "canary-share-01",
) -> tuple[str, str]:
    """Crea el caso y propone el despliegue de un honeypot. Devuelve
    (database, id de la propuesta pendiente)."""
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case(case_id, "Honeypot de prueba", [])
    _limpiar_env_honeypot(monkeypatch)
    r = cli.cmd_deploy_honeypot(
        _args(
            database=db,
            case_id=case_id,
            host=host,
            name=name,
            kind="share canario",
            placement="directorio compartido de invitados",
        )
    )
    assert r == 0
    actions = CaseGraph(db).query_nodes(node_type=NODE_TYPE_ACTION)
    assert len(actions) == 1
    return db, actions[0].id


def _aprobar(db: str, proposal_id: str) -> None:
    """Aprobación humana de la propuesta (mismo log derivado del grafo)."""
    from mamori.core.approval import ApprovalGate
    from mamori.core.policy import PolicyEngine

    gate = ApprovalGate(
        graph=CaseGraph(db),
        audit=AuditLog(f"{db}.audit.db"),
        policy=PolicyEngine(),
    )
    gate.approve(proposal_id, "cristian")


def test_cmd_deploy_honeypot_propone_el_despliegue_al_gate(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    db, proposal_id = _proponer_honeypot(tmp_path, monkeypatch)
    out = capsys.readouterr().out
    assert "Honeypot propuesto" in out
    assert "honeypot_deploy" in out
    assert proposal_id  # la propuesta lleva identificador
    # La ejecución es un paso humano aparte: nada se ejecuta aquí.
    assert "aprobación humana" in out
    # Voz honesta: «dispatched» = el manager lo aceptó; la ejecución en el
    # endpoint la registra el agente (no se promete lo que el framework no
    # puede afirmar).
    assert "active-responses.log" in out
    # Propuesta pendiente en el grafo con la metadata del diseño (el log
    # firmado registra la decisión exacta).
    node = CaseGraph(db).query_nodes(node_type=NODE_TYPE_ACTION)[0]
    data = json.loads(node.data)
    assert data["action_type"] == "honeypot_deploy"
    assert data["target_type"] == "host"
    assert data["target_id"] == "host-01"
    assert data["params"] == {
        "name": "canary-share-01",
        "kind": "share canario",
        "placement": "directorio compartido de invitados",
    }
    assert data["reversible"] is True
    # El log firmado registró la propuesta (agente prevent/esquema 2).
    audit = AuditLog(f"{db}.audit.db")
    assert any(e.action == "propose_action" for e in audit.entries())


def test_cmd_deploy_honeypot_con_caso_inexistente_sale_1(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-p", "Objetivo de prueba", [])
    _limpiar_env_honeypot(monkeypatch)
    r = cli.cmd_deploy_honeypot(
        _args(
            database=db,
            case_id="fantasma",
            host="host-01",
            name="canary-share-01",
            kind=None,
            placement=None,
        )
    )
    assert r == 1
    assert "El caso no existe" in capsys.readouterr().out


def test_cmd_contain_ejecuta_honeypot_con_wazuh_de_produccion(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    """Con MAMORI_WAZUH_* + MAMORI_AR_HONEYPOT_DEPLOY la acción aprobada se
    despacha de verdad (PUT /active-response con el comando del manager y el
    nombre del honeypot como argumento): resultado honesto «dispatched»."""
    from mamori import cli
    from mamori.adapters.wazuh import client as wazuh_client

    db, proposal_id = _proponer_honeypot(tmp_path, monkeypatch)
    _aprobar(db, proposal_id)
    monkeypatch.setenv("MAMORI_WAZUH_HOST", "wazuh.local")
    monkeypatch.setenv("MAMORI_WAZUH_USER", "soc")
    monkeypatch.setenv("MAMORI_WAZUH_PASSWORD", "s3cr3t")
    monkeypatch.setenv("MAMORI_AR_HONEYPOT_DEPLOY", "honeypot-deploy")
    stub = _StubWazuhSend(
        [
            ("POST", "/security/user/auth", 200, '{"data": {"token": "TOKEN123"}}'),
            (
                "PUT",
                "/active-response",
                200,
                '{"message": "Command dispatched", "error": 0}',
            ),
        ]
    )
    monkeypatch.setattr(wazuh_client, "_send", stub)
    r = cli.cmd_contain(
        _args(
            database=db,
            audit_database=f"{db}.audit.db",
            proposal_id=proposal_id,
            scope=["host-01"],
        )
    )
    out = capsys.readouterr().out
    assert r == 0
    assert "Ejecutada:" in out
    assert "dispatched" in out
    # El despacho real: PUT /active-response con el comando del manager, el
    # agente objetivo y el nombre del honeypot como argumento (no una
    # simulación).
    put = [req for req in stub.requests if req["method"] == "PUT"]
    assert len(put) == 1
    assert put[0]["url"].endswith("/active-response")
    body = put[0]["json_body"] or {}
    assert body["command"] == "honeypot-deploy"
    assert body["agents_list"] == ["host-01"]
    assert body["arguments"] == ["canary-share-01"]
    assert body["custom"] is True


def test_cmd_contain_deniega_tipado_sin_comando_ar_de_honeypot(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    """Sin MAMORI_AR_HONEYPOT_DEPLOY no hay comando AR: la escritura rehúsa
    tipada (denegar por defecto), nunca se simula un éxito."""
    from mamori import cli

    db, proposal_id = _proponer_honeypot(tmp_path, monkeypatch)
    _aprobar(db, proposal_id)
    monkeypatch.setenv("MAMORI_WAZUH_HOST", "wazuh.local")
    monkeypatch.setenv("MAMORI_WAZUH_USER", "soc")
    monkeypatch.setenv("MAMORI_WAZUH_PASSWORD", "s3cr3t")
    r = cli.cmd_contain(
        _args(
            database=db,
            audit_database=f"{db}.audit.db",
            proposal_id=proposal_id,
            scope=["host-01"],
        )
    )
    assert r == 1
    assert "no está configurado" in capsys.readouterr().out


def test_cmd_contain_honeypot_deniega_tipado_sin_configuracion_wazuh(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    """Sin MAMORI_WAZUH_HOST no hay camino hacia sistemas externos: la
    escritura rehúsa tipada (denegar por defecto), nunca se simula un éxito."""
    from mamori import cli

    db, proposal_id = _proponer_honeypot(tmp_path, monkeypatch)
    _aprobar(db, proposal_id)
    r = cli.cmd_contain(
        _args(
            database=db,
            audit_database=f"{db}.audit.db",
            proposal_id=proposal_id,
            scope=["host-01"],
        )
    )
    assert r == 1
    assert "manager Wazuh no configurado (MAMORI_WAZUH_HOST)" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# detect (fuentes de detección externas: interpretación + propuesta al gate)
# ---------------------------------------------------------------------------

# Propuesta externa del modelo para detect (darktrace_block_traffic sobre
# did 007 — acción del registro externo, no reversible a declaración).
DETECT_PROPOSE = (
    '\n```json\n{\n  "action_type": "darktrace_block_traffic",\n'
    '  "target_type": "device",\n  "target_id": "007",\n'
    '  "params": {"action": "connection", "duration": "600", '
    '"reason": "exfiltración de datos"},\n'
    '  "reasoning": "el modelo de exfiltración saltó sobre un dispositivo '
    'de producción"\n}\n```\n'
)


def _detect_dets() -> list[ExternalDetection]:
    """Detección externa fija (la procedencia que ve el modelo y muestra el
    CLI)."""
    return [
        ExternalDetection(
            source="darktrace",
            kind="model_breach",
            ref_id="pbid-dt-1",
            target="did=007 · prod-web · 10.0.0.5",
            summary="modelo 'Data Exfiltration' · score 90",
            timestamp="2026-01-02T03:04:05Z",
            evidence='{"pbid": "pbid-dt-1"}',
        )
    ]


def _detect_args(db: str, case_id: str) -> argparse.Namespace:
    return _args(database=db, case_id=case_id, model="ollama")


def test_cmd_detect_interpreta_detecciones_externas_y_propone_al_gate(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-d", "Objetivo de prueba", [])
    monkeypatch.delenv("MAMORI_AUDIT_KEY", raising=False)
    # El caso existe y recibe la propuesta (fuente Scripted + LLM fijo).
    monkeypatch.setattr(cli, "_fetch_external_detections", lambda: _detect_dets())
    monkeypatch.setattr(cli, "_build_llm", lambda args: _StubLLM(DETECT_PROPOSE))
    r = cli.cmd_detect(_detect_args(db, "case-d"))
    out = capsys.readouterr().out
    assert r == 0
    # Procedencia primero: lo que reportó la fuente (dato hostil).
    assert "Detecciones externas" in out
    assert "pbid-dt-1" in out
    assert "did=007" in out
    # Propuesta pendiente en el gate (nivel 1: propone, no ejecuta).
    assert "darktrace_block_traffic" in out
    assert "Espera tu aprobación" in out
    # Reversibilidad honesta: el registro la declara no reversible → aviso
    # explícito (el desbloqueo es manual en el panel).
    assert "no tiene inversa" in out
    assert "Nada se ejecutó" in out
    # El caso recibió la propuesta (nodo de acción en el grafo).
    graph = CaseGraph(db)
    assert len(graph.query_nodes(node_type=NODE_TYPE_ACTION)) == 1


def test_cmd_detect_con_caso_inexistente_sale_1(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-d", "Objetivo de prueba", [])
    monkeypatch.setattr(cli, "_fetch_external_detections", lambda: _detect_dets())
    monkeypatch.setattr(cli, "_build_llm", lambda args: _StubLLM(DETECT_PROPOSE))
    r = cli.cmd_detect(_detect_args(db, "fantasma"))
    assert r == 1
    assert "El caso no existe" in capsys.readouterr().out


def test_cmd_detect_con_fuente_caida_sale_1_nunca_un_vacio_fingido(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import cli
    from mamori.detections import DetectionUnreachableError

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-d", "Objetivo de prueba", [])

    def _caida() -> list[ExternalDetection]:
        raise DetectionUnreachableError("la fuente de detecciones está caída")

    monkeypatch.setattr(cli, "_fetch_external_detections", _caida)
    monkeypatch.setattr(cli, "_build_llm", lambda args: _StubLLM(DETECT_PROPOSE))
    r = cli.cmd_detect(_detect_args(db, "case-d"))
    assert r == 1
    assert "fuente de detecciones" in capsys.readouterr().out


def test_cmd_detect_sin_propuesta_sale_0_el_modelo_no_propone_nada(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
):
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    CaseGraph(db).create_case("case-d", "Objetivo de prueba", [])
    monkeypatch.setattr(cli, "_fetch_external_detections", lambda: _detect_dets())
    monkeypatch.setattr(
        cli, "_build_llm", lambda args: _StubLLM("lo siento, no puedo ayudarte")
    )
    r = cli.cmd_detect(_detect_args(db, "case-d"))
    out = capsys.readouterr().out
    assert r == 0
    # La procedencia se muestra igual (qué reportó la fuente); el modelo no
    # propuso nada justificada.
    assert "pbid-dt-1" in out
    assert "no propuso ninguna acción justificada" in out


# ---------------------------------------------------------------------------
# audit verify
# ---------------------------------------------------------------------------


def test_audit_verify_verifica_la_cadena_y_traduce_equivalencias(
    tmp_path, capsys
):
    from mamori import cli

    audit_db = str(tmp_path / "audit.db")
    log = AuditLog(audit_db)
    # Log legacy (actores reader/engineer, sin agente): equivalencia al
    # leer — lo firmado no se reescribe, sólo se traduce la presentación.
    log.record("reader", "analyze_alert")
    log.record("engineer", "draft_rule")
    r = cli.cmd_audit_verify(_args(database=str(tmp_path / "mamori.db"), audit=audit_db))
    assert r == 0
    out = capsys.readouterr().out
    assert "Cadena de auditoría íntegra: True" in out
    assert "reader→watch" in out
    assert "engineer→harden" in out
    # Manipulación: cambiar el dato sin recalcular el hash → cadena rota.
    con = sqlite3.connect(audit_db)
    con.execute("UPDATE audit_log SET action = 'otra_accion' WHERE seq = 1")
    con.commit()
    con.close()
    r2 = cli.cmd_audit_verify(_args(database=str(tmp_path / "mamori.db"), audit=audit_db))
    assert r2 == 1
    assert "Cadena rota" in capsys.readouterr().out


def test_audit_verify_con_log_vacio_sale_0(tmp_path, capsys):
    from mamori import cli

    r = cli.cmd_audit_verify(
        _args(database=str(tmp_path / "mamori.db"), audit=str(tmp_path / "vacio.db"))
    )
    assert r == 0
    assert "Log vacío o inexistente" in capsys.readouterr().out


def test_audit_verify_derivado_del_grafo(tmp_path, capsys):
    """Sin --audit, el log se deriva del grafo (mismo camino que usan los
    comandos de producto)."""
    from mamori import cli

    db = str(tmp_path / "nodes.db")
    log = AuditLog(cli._derived_audit(db))
    log.record("responder", "isolate_host")
    r = cli.cmd_audit_verify(_args(database=db, audit=None))
    assert r == 0
    out = capsys.readouterr().out
    assert "responder→contain" in out

# ---------------------------------------------------------------------------
# chat (REPL de la superficie CLI sobre el núcleo compartido)
# ---------------------------------------------------------------------------


class _MockChatLLM(BaseLLM):
    """LLM determinista con enrutado por palabra clave (espejo de
    LLM.Mock de Blood): mimikatz → análisis de lsass."""

    def __init__(self) -> None:
        self.calls: list[list[Message]] = []

    def chat(self, messages: list[Message]) -> LLMResult:
        self.calls.append(messages)
        last = messages[-1].content.lower()
        if "mimikatz" in last:
            return LLMResult(text="Análisis: lsass accesado de forma anómala.")
        return LLMResult(text="Análisis completado.")

    def chat_stream(self, messages: list[Message]):
        yield self.chat(messages).text


def _chat_args(target: str, model: str) -> argparse.Namespace:
    """Args de chat (mismo patrón que el resto de tests del CLI)."""
    return argparse.Namespace(
        target=target,
        model=model,
        ollama_model="llama3",
        openai_model="gpt-4o-mini",
    )


def _lines_have(lines: str, needle: str) -> bool:
    """¿El texto de salida contiene la subcadena? (helper de tests)."""
    return needle in lines


def test_cmd_chat_conversa_multi_turno_y_termina_con_salir(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    from mamori import cli

    inputs = ["analiza mimikatz en prod-web-server", "salir"]
    monkeypatch.setattr("builtins.input", lambda prompt="": inputs.pop(0))
    monkeypatch.setattr(cli, "_build_llm", lambda args: _MockChatLLM())
    r = cli.cmd_chat(_chat_args("watch", "ollama"))
    out = capsys.readouterr().out
    assert r == 0
    # Cabecera con objetivo + respuesta del mock (mimikatz → lsass)
    # + despedida. El historial vive en la sesión (núcleo chat).
    assert _lines_have(out, "objetivo: watch")
    assert _lines_have(out, "lsass")
    assert _lines_have(out, "Sesión de chat cerrada")


def test_cmd_chat_conversa_con_el_objetivo_detect(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    from mamori import cli

    # El objetivo detect (detecciones externas) es superficie del chat:
    # conversación con su persona y cierre limpio.
    inputs = ["¿qué reportan las fuentes externas?", "salir"]
    monkeypatch.setattr("builtins.input", lambda prompt="": inputs.pop(0))
    monkeypatch.setattr(cli, "_build_llm", lambda args: _MockChatLLM())
    r = cli.cmd_chat(_chat_args("detect", "ollama"))
    out = capsys.readouterr().out
    assert r == 0
    assert _lines_have(out, "objetivo: detect")
    assert _lines_have(out, "Análisis completado")
    assert _lines_have(out, "Sesión de chat cerrada")


def test_cmd_chat_termina_cuando_el_guion_se_agota(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    from mamori import cli

    inputs = ["¿qué ves en el scope?"]

    def _input(prompt: str = "") -> str:
        if inputs:
            return inputs.pop(0)
        raise EOFError  # guion agotado = EOF (Ctrl-D)

    monkeypatch.setattr("builtins.input", _input)
    monkeypatch.setattr(cli, "_build_llm", lambda args: _MockChatLLM())
    r = cli.cmd_chat(_chat_args("all", "ollama"))
    out = capsys.readouterr().out
    assert r == 0
    # Un turno y fin: sin «salir» en el guion, el agotamiento (EOF)
    # cierra la sesión limpiamente.
    assert _lines_have(out, "Sesión de chat cerrada")


def test_cmd_chat_objetivo_o_modelo_desconocido_es_error_tipado(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    from mamori import cli

    # Denegar por defecto: lo desconocido no es un fallback silencioso.
    monkeypatch.setattr("builtins.input", lambda prompt="": "")
    r = cli.cmd_chat(_chat_args("nope", "ollama"))
    out = capsys.readouterr().out
    assert r == 1
    assert _lines_have(out, "Objetivo no reconocido")
    r2 = cli.cmd_chat(_chat_args("watch", "gpt4o"))
    out2 = capsys.readouterr().out
    assert r2 == 1
    assert _lines_have(out2, "Modelo no reconocido")


def test_cmd_chat_fallo_del_backend_mensaje_tipado_y_sesion_continua(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    from mamori import cli
    from mamori.llm.errors import NetworkError

    class _FlakyLLM(BaseLLM):
        """Backend que falla el primer turno y responde el segundo."""

        def __init__(self) -> None:
            self.calls = 0

        def chat(self, messages: list[Message]) -> LLMResult:
            self.calls += 1
            if self.calls == 1:
                raise NetworkError("backend caído")
            return LLMResult(text="Análisis completado.")

        def chat_stream(self, messages: list[Message]):
            raise NetworkError("backend caído")

    inputs = ["analiza mimikatz", "¿y qué más ves?", "salir"]
    monkeypatch.setattr("builtins.input", lambda prompt="": inputs.pop(0))
    monkeypatch.setattr(cli, "_build_llm", lambda args: _FlakyLLM())
    r = cli.cmd_chat(_chat_args("watch", "ollama"))
    out = capsys.readouterr().out
    assert r == 0
    # Mensaje tipado y la sesión continúa: el turno siguiente sí responde.
    assert _lines_have(out, "El backend LLM no respondió; la sesión continúa.")
    assert _lines_have(out, "Análisis completado")
