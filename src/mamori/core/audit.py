"""Log de auditoría encadenado y firmado.

Solo añadir. Cada entrada contiene hash de la anterior.
Un agente no tiene acceso de escritura a su propio log.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from typing import Any

from sqlalchemy import Column, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker


class Base(DeclarativeBase):
    pass


class AuditEntry(Base):
    __tablename__ = "audit_log"

    # seq captura el orden de inserción real: el timestamp tiene granularidad de
    # segundos y el id es un uuid aleatorio, ninguno recupera el orden por sí solo.
    seq: int = Column(Integer, primary_key=True, autoincrement=True)
    id: str = Column(String(36), nullable=False, default=lambda: str(uuid.uuid4()))
    timestamp: int = Column(String(16), nullable=False)
    actor: str = Column(String(64), nullable=False)
    action: str = Column(String(64), nullable=False)
    target: str = Column(String(256), nullable=True)
    detail: str = Column(Text, nullable=True)
    decision: str = Column(String(32), nullable=True)  # approved, denied, pending
    approver: str = Column(String(64), nullable=True)
    prev_hash: str = Column(String(64), nullable=False, default="0" * 64)
    entry_hash: str = Column(String(64), nullable=False)
    # Firma HMAC-SHA256 de entry_hash con la clave del operador. Detecta no solo
    # manipulaciones estructurales (la cadena) sino entradas forjadas por quien
    # tenga acceso de escritura al almacén pero no la clave (autenticación).
    signature: str = Column(String(64), nullable=True)


def _hash(entry: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()


def _sign(key: bytes, entry_hash: str) -> str:
    """Firma HMAC-SHA256 de un hash de entrada con la clave del operador."""
    return hmac.new(key, entry_hash.encode(), hashlib.sha256).hexdigest()


class AuditLog:
    """Log de auditoría encadenado. Solo escritura Append-Only.

    Si se pasa ``signing_key``, cada entrada se firma con HMAC-SHA256: la
    cadena detecta manipulaciones estructurales y la firma autentica quién
    escribió la entrada (alguien con acceso de escritura al almacén pero sin la
    clave no puede forjar entradas válidas).
    """

    def __init__(self, db_path: str = "audit.db", signing_key: bytes | str | None = None):
        if isinstance(signing_key, str):
            signing_key = signing_key.encode("utf8")
        self._signing_key = signing_key
        if db_path == ":memory:":
            from sqlalchemy.pool import StaticPool
            self._engine = create_engine(
                "sqlite:///:memory:",
                connect_args={"check_same_thread": False},
                poolclass=StaticPool,
            )
        else:
            self._engine = create_engine(f"sqlite:///{db_path}")
        Base.metadata.create_all(self._engine)
        # expire_on_commit=False: record() devuelve la entrada tras el commit y
        # debe seguir siendo consultable fuera de la sesión (mismo patrón que
        # CaseGraph); si no, acceder a sus campos lanza DetachedInstanceError.
        self._session_factory = sessionmaker(bind=self._engine, expire_on_commit=False)

    def _session(self):
        return self._session_factory()

    def record(
        self,
        actor: str,
        action: str,
        *,
        target: str | None = None,
        detail: str | None = None,
        decision: str | None = None,
        approver: str | None = None,
    ) -> AuditEntry:
        with self._session() as sess:
            # Obtener hash del último entry
            last = sess.query(AuditEntry).order_by(AuditEntry.seq.desc()).first()
            prev = last.entry_hash if last else "0" * 64

            entry = AuditEntry(
                timestamp=str(int(time.time())),
                actor=actor,
                action=action,
                target=target,
                detail=detail,
                decision=decision,
                approver=approver,
                prev_hash=prev,
            )

            payload = {
                "ts": entry.timestamp,
                "actor": entry.actor,
                "action": entry.action,
                "target": entry.target,
                "detail": entry.detail,
                "decision": entry.decision,
                "approver": entry.approver,
                "prev": entry.prev_hash,
            }
            entry.entry_hash = _hash(payload)
            if self._signing_key is not None:
                entry.signature = _sign(self._signing_key, entry.entry_hash)

            sess.add(entry)
            sess.commit()
            return entry

    def entries_for(self, target: str) -> list[AuditEntry]:
        """Entradas de auditoría cuyo objetivo es `target`, en orden de inserción."""
        with self._session() as sess:
            return (
                sess.query(AuditEntry)
                .filter(AuditEntry.target == target)
                .order_by(AuditEntry.seq)
                .all()
            )

    def verify_chain(self) -> bool:
        """Verificar integridad y autenticidad de toda la cadena."""
        with self._session() as sess:
            entries = sess.query(AuditEntry).order_by(AuditEntry.seq).all()
            prev_hash = "0" * 64
            for entry in entries:
                expected = _hash({
                    "ts": entry.timestamp,
                    "actor": entry.actor,
                    "action": entry.action,
                    "target": entry.target,
                    "detail": entry.detail,
                    "decision": entry.decision,
                    "approver": entry.approver,
                    "prev": prev_hash,
                })
                if entry.entry_hash != expected:
                    return False
                # Si el log se firmó, cada entrada debe llevar firma válida.
                if (
                    self._signing_key is not None
                    and entry.signature != _sign(self._signing_key, entry.entry_hash)
                ):
                    return False
                prev_hash = entry.entry_hash
            return True