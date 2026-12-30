"""Prueba cruzada de interoperabilidad entre las dos versiones.

Un registro firmado por Blood lo verifica Python (este fichero); el otro
sentido (firmado por Python, verificado por Blood) vive en
``src/mamori/core/interop_tests.blood`` del repo ``mamori-keppan``. Los
fixtures están commiteados: cada versión escribió su propio log con su
escritor real y la otra lo verifica. La receta de hash es la serialización
canónica compartida (JSON compacto, orden de declaración, ``null``, UTF-8
crudo — ``_hash`` en ``core/audit.py`` y ``std.json.encode`` en Blood); sin
esa receta, «Python es la referencia» sería una frase y no una garantía.

La manipulación se prueba también: cambiar un byte, borrar una entrada y
reordenar dos — la verificación falla en los tres casos, en ambas versiones.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from pathlib import Path

from mamori.core.audit import ZERO_HASH, AuditLog

FIXTURE = Path(__file__).parent / "fixtures" / "written-by-blood.jsonl"
KEY = b"clave-del-operador"

COLUMNS = (
    "seq",
    "id",
    "timestamp",
    "actor",
    "action",
    "target",
    "detail",
    "decision",
    "approver",
    "schema",
    "agent",
    "profile",
    "prev_hash",
    "entry_hash",
    "signature",
)


def _convert(tmp_path: Path, mutate=None) -> str:
    """Convierte el JSONL firmado por Blood al almacén SQLite de Python.

    Campos, hashes y firmas se conservan tal cual: la prueba cruzada no
    re-firma nada, sólo cambia el contenedor. ``mutate`` (opcional) manipula
    las filas antes de insertarlas (casos de manipulación).
    """
    db = str(tmp_path / "interop.db")
    AuditLog(db)  # crea la tabla
    rows = [json.loads(line) for line in FIXTURE.read_text(encoding="utf-8").splitlines()]
    if mutate is not None:
        rows = mutate(rows)
    con = sqlite3.connect(db)
    placeholders = ", ".join('?' * len(COLUMNS))
    quoted = ", ".join(f'"{c}"' for c in COLUMNS)
    for row in rows:
        con.execute(
            f'INSERT INTO audit_log ({quoted}) VALUES ({placeholders})',
            tuple(row[c] for c in COLUMNS),
        )
    con.commit()
    con.close()
    return db


def test_blood_written_log_verifies_in_python(tmp_path: Path) -> None:
    db = _convert(tmp_path)
    log = AuditLog(db, signing_key=KEY)
    assert log.verify_chain() is True
    entries = log.entries()
    assert len(entries) == 5
    # Los actores antiguos se resuelven por la tabla de equivalencias al leer.
    assert [e.actor_equivalent for e in entries] == [
        "watch",
        "harden",
        "contain",
        "watch",
        "hunt",
    ]
    # Las tres primeras en forma histórica, las dos últimas en esquema 2.
    assert [e.schema for e in entries] == [None, None, None, 2, 2]
    # HMAC-SHA256 sobre entry_hash: la misma clave verifica en las dos
    # versiones (std.crypto y hashlib coinciden en los vectores, KAT).
    for e in entries:
        assert e.signature == hmac.new(KEY, e.entry_hash.encode(), hashlib.sha256).hexdigest()
    assert entries[0].prev_hash == ZERO_HASH


def test_tamper_change_byte_fails(tmp_path: Path) -> None:
    db = _convert(tmp_path, mutate=lambda rows: [{**rows[0], "detail": "wazuhX"}, *rows[1:]])
    assert AuditLog(db, signing_key=KEY).verify_chain() is False


def test_tamper_delete_entry_fails(tmp_path: Path) -> None:
    db = _convert(tmp_path, mutate=lambda rows: [rows[0], *rows[2:]])
    assert AuditLog(db, signing_key=KEY).verify_chain() is False


def test_tamper_reorder_entries_fails(tmp_path: Path) -> None:
    def reorder(rows: list[dict]) -> list[dict]:
        out = list(rows)
        out[1], out[2] = out[2], out[1]
        for i, row in enumerate(out):
            row["seq"] = i
        return out

    db = _convert(tmp_path, mutate=reorder)
    assert AuditLog(db, signing_key=KEY).verify_chain() is False