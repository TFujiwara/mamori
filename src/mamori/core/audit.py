"""Log de auditoría encadenado y firmado.

Solo añadir: cada entrada contiene hash de la anterior y, si hay clave de
operador, una firma HMAC-SHA256. La cadena detecta manipulaciones
estructurales; la firma autentica quién escribió la entrada.

Versión de esquema (v1.0): ``schema`` ausente o ``1`` es la forma histórica
(payload legacy); ``2`` añade el agente concreto y su perfil de permisos al
payload hasheado (``AuditPayloadV2``). Las entradas antiguas no se reescriben:
la verificación recalcula el hash según el esquema de cada entrada, de modo
que registros antiguos y nuevos verifican igual.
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

#: Versión de esquema con agente y perfil en el payload hasheado.
SCHEMA_V2 = 2

#: Hash de arranque de la cadena (primera entrada: no hay anterior).
ZERO_HASH = "0" * 64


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
    # Versión de esquema del registro (None/1 = forma histórica, 2 = con
    # agente y perfil en el payload hasheado).
    schema: int | None = Column(Integer, nullable=True)
    # Agente concreto que escribió la entrada (watch/hunt/harden/contain).
    agent: str = Column(String(64), nullable=True)
    # Perfil de permisos del agente (reader/engineer/responder).
    profile: str = Column(String(64), nullable=True)
    prev_hash: str = Column(String(64), nullable=False, default=ZERO_HASH)
    entry_hash: str = Column(String(64), nullable=False)
    # Firma HMAC-SHA256 de entry_hash con la clave del operador. Detecta no solo
    # manipulaciones estructurales (la cadena) sino entradas forjadas por quien
    # tenga acceso de escritura al almacén pero no la clave (autenticación).
    signature: str = Column(String(64), nullable=True)

    @property
    def actor_equivalent(self) -> str:
        """Actor de esta entrada resuelto por la tabla de equivalencias (al
        leer). El registro firmado no se toca: sólo se traduce la presentación.
        """
        return audit_actor_equivalent(self.actor, self.action, self.detail)


def _hash(entry: dict[str, Any]) -> str:
    """Serialización canónica compartida con Blood (`core/audit.blood`):
    JSON compacto (separadores `,`/`:`), orden de inserción (sin `sort_keys`),
    `null` para None y UTF-8 crudo (sin escape \\uXXXX). Las dos versiones
    hashean los mismos bytes: un registro firmado por una lo verifica la otra
    (prueba cruzada de interoperabilidad, tests/test_audit_interop.py)."""
    return hashlib.sha256(
        json.dumps(entry, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()


def _sign(key: bytes, entry_hash: str) -> str:
    """Firma HMAC-SHA256 de un hash de entrada con la clave del operador."""
    return hmac.new(key, entry_hash.encode(), hashlib.sha256).hexdigest()


def audit_actor_equivalent(actor: str, action: str, detail: str | None) -> str:
    """Tabla de equivalencias de actores antiguos → productos v1.0.

    Se aplica al LEER (resolución de presentación); lo ya firmado no se
    reescribe nunca.

    - ``reader`` → ``watch`` o ``hunt``, según el caso: una entrada cuya
      acción o detalle menciona investigación/hunting (VQL) es ``hunt``;
      triaje y agrupación de alertas son ``watch``.
    - ``engineer`` → ``harden``.
    - ``responder`` → ``contain``.

    Cualquier otro actor (system, approval_gate, humanos…) se deja tal cual:
    la tabla sólo traduce los tres nombres históricos de perfil.
    """
    if actor == "reader":
        # reader → watch o hunt según el caso: cazar/investigar (VQL) es
        # Hunt; el resto de actividad lectora es Watch.
        text = (action + (detail or "")).lower()
        if "hunt" in text or "vql" in text or "investiga" in text:
            return "hunt"
        return "watch"
    if actor == "engineer":
        return "harden"
    if actor == "responder":
        return "contain"
    return actor


class AuditLog:
    """Log de auditoría encadenado. Solo escritura Append-Only.

    Si se pasa ``signing_key``, cada entrada se firma con HMAC-SHA256: la
    cadena detecta manipulaciones estructurales y la firma autentica quién
    escribió la entrada (alguien con acceso de escritura al almacén pero sin la
    clave no puede forjar entradas válidas).
    """

    def __init__(
        self,
        db_path: str = "audit.db",
        signing_key: bytes | str | None = None,
        agent: str | None = None,
        profile: str | None = None,
    ):
        if isinstance(signing_key, str):
            signing_key = signing_key.encode("utf8")
        self._signing_key = signing_key
        # Agente producto por defecto de las entradas nuevas (v1.0): con
        # ``profile``, toda entrada escrita por este log sale con esquema 2.
        # Los argumentos explícitos de ``record`` tienen prioridad (la CLI
        # compone el log con el agente del producto: watch/hunt/harden/contain).
        self._agent = agent
        self._profile = profile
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
        agent: str | None = None,
        profile: str | None = None,
    ) -> AuditEntry:
        """Registra una entrada: la encadena con la anterior y la firma si hay
        clave. Solo añadir.

        Con ``agent`` y ``profile`` la entrada se escribe con esquema 2: guarda
        el agente concreto y su perfil de permisos y los incluye en el payload
        hasheado. Sin ambos, la forma histórica (esquema 1/None): una entrada
        a medias no se declara «con procedencia de agente» (denegar por
        defecto). Los argumentos explícitos tienen prioridad sobre los defaults
        del log.
        """
        with self._session() as sess:
            # Obtener hash del último entry
            last = sess.query(AuditEntry).order_by(AuditEntry.seq.desc()).first()
            prev = last.entry_hash if last else ZERO_HASH

            # Agente/perfil efectivos: los argumentos explícitos tienen
            # prioridad sobre los defaults del log.
            eff_agent = agent if agent is not None else self._agent
            eff_profile = profile if profile is not None else self._profile
            # Esquema 2 sólo cuando hay agente Y perfil.
            keyed = eff_agent is not None and eff_profile is not None
            schema = SCHEMA_V2 if keyed else None

            entry = AuditEntry(
                timestamp=str(int(time.time())),
                actor=actor,
                action=action,
                target=target,
                detail=detail,
                decision=decision,
                approver=approver,
                schema=schema,
                agent=eff_agent,
                profile=eff_profile,
                prev_hash=prev,
            )

            if keyed:
                payload = {
                    "ts": entry.timestamp,
                    "actor": entry.actor,
                    "action": entry.action,
                    "agent": eff_agent,
                    "profile": eff_profile,
                    "target": entry.target,
                    "detail": entry.detail,
                    "decision": entry.decision,
                    "approver": entry.approver,
                    "prev": entry.prev_hash,
                }
            else:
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

    def entries(self) -> list[AuditEntry]:
        """Todas las entradas del log en orden de inserción (sólo lectura:
        ``audit verify`` y la interfaz leen desde aquí; nada se reescribe)."""
        with self._session() as sess:
            return sess.query(AuditEntry).order_by(AuditEntry.seq).all()

    def verify_chain(self) -> bool:
        """Verificar integridad y autenticidad de toda la cadena.

        Cada ``entry_hash`` cuadra con su payload re-canonicalizado según el
        ESQUEMA de la entrada (legacy o V2), el encadenado une cada entrada con
        la anterior y, si el log se firmó, cada firma HMAC con la clave. Las
        entradas antiguas y las nuevas verifican igual: nada se reescribe.
        Denegar por defecto: cualquier discrepancia es ``False``.
        """
        with self._session() as sess:
            entries = sess.query(AuditEntry).order_by(AuditEntry.seq).all()
            prev_hash = ZERO_HASH
            for entry in entries:
                if entry.schema == SCHEMA_V2:
                    expected = _hash({
                        "ts": entry.timestamp,
                        "actor": entry.actor,
                        "action": entry.action,
                        "agent": entry.agent,
                        "profile": entry.profile,
                        "target": entry.target,
                        "detail": entry.detail,
                        "decision": entry.decision,
                        "approver": entry.approver,
                        "prev": prev_hash,
                    })
                else:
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