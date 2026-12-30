"""Tests de la auditoría v1.0 (espejo de core/audit.blood): versión de
esquema, agente+perfil en las entradas nuevas, verificación mixta (antiguas y
nuevas verifican igual), detección de manipulaciones y tabla de equivalencias
de actores al leer.

Sin red: SQLite en memoria o en fichero temporal; las manipulaciones se
simulan con acceso de escritura crudo al almacén (sqlite3), como haría quien
tiene acceso al fichero pero no la clave.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3

import pytest

from mamori.core.audit import SCHEMA_V2, AuditLog, audit_actor_equivalent

# ---------------------------------------------------------------------------
# Esquema: forma histórica y forma V2
# ---------------------------------------------------------------------------


def test_entrada_legacy_conserva_su_payload_historico():
    """Sin agente+perfil la entrada sale con la forma histórica (schema None)
    y su hash cuadra con el payload legacy: los registros ya firmados no
    cambian de forma."""
    audit = AuditLog(":memory:")
    e = audit.record("reader", "read_alert", target="a-1", detail="d")
    assert e.schema is None
    assert e.agent is None and e.profile is None
    expected = hashlib.sha256(
        json.dumps(
            {
                "ts": e.timestamp,
                "actor": "reader",
                "action": "read_alert",
                "target": "a-1",
                "detail": "d",
                "decision": None,
                "approver": None,
                "prev": "0" * 64,
            },
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode()
    ).hexdigest()
    assert e.entry_hash == expected


def test_esquema_2_guarda_agente_concreto_y_perfil():
    audit = AuditLog(":memory:")
    e = audit.record(
        "watch", "group_alerts", target="c-1", agent="watch", profile="reader"
    )
    assert e.schema == SCHEMA_V2
    assert e.agent == "watch"
    assert e.profile == "reader"
    expected = hashlib.sha256(
        json.dumps(
            {
                "ts": e.timestamp,
                "actor": "watch",
                "action": "group_alerts",
                "agent": "watch",
                "profile": "reader",
                "target": "c-1",
                "detail": None,
                "decision": None,
                "approver": None,
                "prev": "0" * 64,
            },
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode()
    ).hexdigest()
    assert e.entry_hash == expected
    assert audit.verify_chain() is True


@pytest.mark.parametrize(
    "kwargs",
    [
        {"agent": "watch"},  # sin perfil: a medias
        {"profile": "reader"},  # sin agente: a medias
    ],
)
def test_entrada_a_medias_no_se_declara_con_procedencia(kwargs):
    """Denegar por defecto: una entrada con agente o perfil a medias se
    escribe con la forma histórica (no se declara «con procedencia de
    agente»), aunque las columnas conserven el dato."""
    audit = AuditLog(":memory:")
    e = audit.record("contain", "isolate", target="h-1", **kwargs)
    assert e.schema is None
    assert audit.verify_chain() is True


def test_log_con_defaults_de_agente_y_perfil():
    """El log puede nacer con el agente del producto: toda entrada sale con
    esquema 2; los argumentos explícitos de record tienen prioridad."""
    audit = AuditLog(":memory:", agent="contain", profile="responder")
    e1 = audit.record("contain", "isolate_host", target="h-1")
    assert e1.schema == SCHEMA_V2 and e1.agent == "contain"
    # Explícito manda sobre el default del log.
    e2 = audit.record("watch", "group_alerts", agent="watch")
    assert e2.schema == SCHEMA_V2
    assert e2.agent == "watch" and e2.profile == "responder"
    assert audit.verify_chain() is True


# ---------------------------------------------------------------------------
# Verificación mixta: antiguas y nuevas verifican igual (test del handoff)
# ---------------------------------------------------------------------------


def test_cadena_mixta_antiguas_y_nuevas_verifican_igual(tmp_path):
    """El handoff: «la verificación de la cadena debe pasar igual sobre
    registros antiguos y nuevos». Nada se reescribe."""
    db = str(tmp_path / "audit.db")
    audit = AuditLog(db, signing_key="clave-del-operador")
    audit.record("reader", "read_alert", target="c-1")  #legacy
    audit.record("reader", "hunt_vql", target="c-1")  #legacy
    audit.record(
        "watch", "group_alerts", target="c-1", agent="watch", profile="reader"
    )  #v2
    audit.record(
        "contain",
        "isolate_host",
        target="h-1",
        decision="approved",
        approver="ana",
        agent="contain",
        profile="responder",
    )  #v2
    assert audit.verify_chain() is True
    # Y la firma sigue autenticando toda la cadena mixta.
    tampered = AuditLog(db, signing_key="otra-clave")
    assert tampered.verify_chain() is False


def test_entries_devuelve_todo_en_orden(tmp_path):
    db = str(tmp_path / "audit.db")
    audit = AuditLog(db)
    audit.record("reader", "a1", target="t")
    audit.record("engineer", "a2", target="t", agent="harden", profile="engineer")
    entries = audit.entries()
    assert [e.seq for e in entries] == [1, 2]
    assert [e.action for e in entries] == ["a1", "a2"]
    # entries_for sigue filtrando por objetivo.
    assert len(audit.entries_for("t")) == 2
    assert audit.entries_for("otro") == []


# ---------------------------------------------------------------------------
# Manipulaciones del almacén (acceso de escritura crudo, sin la clave)
# ---------------------------------------------------------------------------


def _swap_seq(db_path: str, a: int, b: int) -> None:
    """Intercambia los seq de dos entradas (reordenar el log)."""
    con = sqlite3.connect(db_path)
    con.execute("UPDATE audit_log SET seq = -1 WHERE seq = ?", (a,))
    con.execute("UPDATE audit_log SET seq = ? WHERE seq = ?", (a, b))
    con.execute("UPDATE audit_log SET seq = ? WHERE seq = -1", (b,))
    con.commit()
    con.close()


def test_manipular_un_dato_de_entrada_esquema_2_se_detecta(tmp_path):
    db = str(tmp_path / "audit.db")
    audit = AuditLog(db, signing_key="clave")
    audit.record("watch", "group_alerts", agent="watch", profile="reader")
    audit.record("contain", "isolate", agent="contain", profile="responder")
    assert audit.verify_chain() is True
    con = sqlite3.connect(db)
    con.execute("UPDATE audit_log SET agent = 'otro' WHERE seq = 1")
    con.commit()
    con.close()
    assert AuditLog(db, signing_key="clave").verify_chain() is False


def test_manipular_la_firma_se_detecta(tmp_path):
    db = str(tmp_path / "audit.db")
    audit = AuditLog(db, signing_key="clave")
    audit.record("watch", "x", agent="watch", profile="reader")
    con = sqlite3.connect(db)
    con.execute("UPDATE audit_log SET signature = 'forjada' WHERE seq = 1")
    con.commit()
    con.close()
    assert AuditLog(db, signing_key="clave").verify_chain() is False


def test_borrar_una_entrada_se_detecta(tmp_path):
    db = str(tmp_path / "audit.db")
    audit = AuditLog(db)
    audit.record("reader", "a1")
    audit.record("reader", "a2")
    con = sqlite3.connect(db)
    con.execute("DELETE FROM audit_log WHERE seq = 1")
    con.commit()
    con.close()
    assert AuditLog(db).verify_chain() is False


def test_reordenar_entradas_se_detecta(tmp_path):
    db = str(tmp_path / "audit.db")
    audit = AuditLog(db)
    audit.record("reader", "a1")
    audit.record("reader", "a2")
    audit.record("reader", "a3")
    _swap_seq(db, 1, 2)
    assert AuditLog(db).verify_chain() is False


# ---------------------------------------------------------------------------
# Tabla de equivalencias de actores (al leer; lo firmado no se toca)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "actor,action,detail,expected",
    [
        ("reader", "hunt_vql", None, "hunt"),
        ("reader", "read_alert", None, "watch"),
        ("reader", "analyze", "investiga host-01 con VQL", "hunt"),
        ("reader", "triage", "agrupó 3 alertas", "watch"),
        ("reader", "HUNT", None, "hunt"),  # case-insensitive
        ("engineer", "draft_sigma", None, "harden"),
        ("responder", "isolate_host", None, "contain"),
        ("system", "boot", None, "system"), # otros: tal cual
        ("human_ana", "approve", None, "human_ana"),
        ("approval_gate", "decision", None, "approval_gate"),
    ],
)
def test_tabla_de_equivalencias(actor, action, detail, expected):
    assert audit_actor_equivalent(actor, action, detail) == expected


def test_actor_equivalent_resuelve_la_entrada_sin_tocar_el_registro(tmp_path):
    db = str(tmp_path / "audit.db")
    audit = AuditLog(db)
    e = audit.record("reader", "hunt_vql", target="c-1")
    assert e.actor_equivalent == "hunt"
    # El registro firmado no se reescribe: el actor almacenado sigue siendo
    # el histórico.
    stored = audit.entries()[0]
    assert stored.actor == "reader"
    assert stored.actor_equivalent == "hunt"
    assert audit.verify_chain() is True