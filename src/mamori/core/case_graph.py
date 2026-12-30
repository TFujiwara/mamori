"""Grafo del caso: memoria compartida con procedencia.

Cada nodo almacena qué agente lo creó, qué herramienta usó, la consulta exacta,
el resultado bruto, la marca de tiempo y el modelo. Las aristas llevan relación
y procedencia.

Almacenamiento: SQLite (capa reemplazable por grafo dedicado en futuro).
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from typing import Any

from sqlalchemy import (
    Column,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import DeclarativeBase, sessionmaker

# ──────────────────────────────────────────────────────────────────────────────
# Modelo ORM
# ──────────────────────────────────────────────────────────────────────────────


class Base(DeclarativeBase):
    pass


class CaseNode(Base):
    """Nodo del grafo con procedencia completa."""

    __tablename__ = "case_nodes"

    # seq captura el orden de inserción real: created_at tiene granularidad de
    # segundos y no sirve para encadenar de forma determinista.
    seq: int = Column(Integer, primary_key=True, autoincrement=True)
    id: str = Column(String(36), nullable=False, unique=True, default=lambda: str(uuid.uuid4()))
    node_type: str = Column(String(32), nullable=False, index=True)
    # Campos propios del tipo (serializados)
    data: str = Column(Text, nullable=False, default="{}")
    # Procedencia
    source_agent: str = Column(String(32), nullable=False)
    source_tool: str = Column(String(128), nullable=True)
    source_query: str = Column(Text, nullable=True)
    source_raw_ref: str = Column(String(128), nullable=True)  # referencia a almacenamiento
    created_at: float = Column(Integer, nullable=False, default=lambda: int(time.time()))
    model_used: str = Column(String(64), nullable=True)
    # Cadena hash para integridad encadenada
    parent_hash: str = Column(String(64), nullable=True, default="0" * 64)
    node_hash: str = Column(String(64), nullable=True)  # self hash
    chain_hash: str = Column(String(64), nullable=False)  # parent_hash + self_hash


class CaseEdge(Base):
    """Arista con relación y procedencia."""

    __tablename__ = "case_edges"

    id: str = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    source_id: str = Column(String(36), ForeignKey("case_nodes.id"), nullable=False)
    target_id: str = Column(String(36), ForeignKey("case_nodes.id"), nullable=False)
    relation: str = Column(String(64), nullable=False)  # ejecó, conectó, evidencia de...
    source_agent: str = Column(String(32), nullable=False)
    source_tool: str = Column(String(128), nullable=True)
    created_at: float = Column(Integer, nullable=False, default=lambda: int(time.time()))


# ──────────────────────────────────────────────────────────────────────────────
# Datos auxiliares
# ──────────────────────────────────────────────────────────────────────────────

NODE_TYPE_CASE = "case"
NODE_TYPE_ALERT = "alert"
NODE_TYPE_HOST = "host"
NODE_TYPE_ACCOUNT = "account"
NODE_TYPE_PROCESS = "process"
NODE_TYPE_ARTIFACT = "artifact"
NODE_TYPE_INDICATOR = "indicator"
NODE_TYPE_MITRE = "technique"
NODE_TYPE_HYPOTHESIS = "hypothesis"
NODE_TYPE_ACTION = "action"
NODE_TYPE_RULE = "rule"  # borrador de regla Sigma (agente de detecciones)


def _hash(*parts: str) -> str:
    return hashlib.sha256("".join(parts).encode()).hexdigest()


# ──────────────────────────────────────────────────────────────────────────────
# API pública
# ──────────────────────────────────────────────────────────────────────────────


class CaseGraph:
    """Acceso al grafo del caso vía SQLite."""

    def __init__(self, db_path: str = "mamori.db"):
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
        # expire_on_commit=False: los métodos públicos devuelven entidades de
        # sesiones cortas y deben seguir siendo consultables tras el commit.
        self._session_factory = sessionmaker(bind=self._engine, expire_on_commit=False)

    def session(self):
        return self._session_factory()

    # ── Caso ──────────────────────────────────────────────────────────────

    def create_case(self, case_id: str, objective: str, scope: list[str]) -> CaseNode:
        with self.session() as sess:
            data = json.dumps({
                "case_id": case_id,
                "objective": objective,
                "scope": scope,
                "status": "open",
            })
            node = CaseNode(
                id=case_id,
                node_type=NODE_TYPE_CASE,
                data=data,
                source_agent="system",
                source_tool="mamori",
                parent_hash="0" * 64,
            )
            self._compute_hash(node, "0" * 64)
            sess.add(node)
            sess.commit()
            return node

    def get_case(self, case_id: str) -> CaseNode | None:
        with self.session() as sess:
            return sess.query(CaseNode).filter_by(id=case_id, node_type=NODE_TYPE_CASE).first()

    # ── Nodos ─────────────────────────────────────────────────────────────

    def add_node(
        self,
        node_type: str,
        data: dict[str, Any],
        *,
        agent: str,
        tool: str | None = None,
        query: str | None = None,
        raw_ref: str | None = None,
        model: str | None = None,
    ) -> CaseNode:
        with self.session() as sess:
            # Buscar último hash del grafo
            last = sess.query(CaseNode).order_by(CaseNode.seq.desc()).first()
            parent = last.chain_hash if last else "0" * 64
            
            node = CaseNode(
                node_type=node_type,
                data=json.dumps(data),
                source_agent=agent,
                source_tool=tool,
                source_query=query,
                source_raw_ref=raw_ref,
                model_used=model,
                parent_hash=parent,
            )
            self._compute_hash(node, parent)
            sess.add(node)
            sess.flush()
            sess.commit()
            return node

    def query_nodes(self, node_type: str | None = None, agent: str | None = None):
        with self.session() as sess:
            q = sess.query(CaseNode)
            if node_type:
                q = q.filter_by(node_type=node_type)
            if agent:
                q = q.filter_by(source_agent=agent)
            return q.all()

    # ── Aristas ───────────────────────────────────────────────────────────

    def add_edge(
        self,
        source_id: str,
        target_id: str,
        relation: str,
        *,
        agent: str,
        tool: str | None = None,
    ) -> CaseEdge:
        with self.session() as sess:
            edge = CaseEdge(
                source_id=source_id,
                target_id=target_id,
                relation=relation,
                source_agent=agent,
                source_tool=tool,
            )
            sess.add(edge)
            sess.commit()
            return edge

    def get_related(
        self, node_id: str, relation: str | None = None
    ) -> list[CaseNode]:
        with self.session() as sess:
            q = (
                sess.query(CaseNode)
                .join(CaseEdge, CaseEdge.target_id == CaseNode.id)
                .filter(CaseEdge.source_id == node_id)
            )
            if relation:
                q = q.filter(CaseEdge.relation == relation)
            return q.all()

    # ── Integridad ────────────────────────────────────────────────────────

    def _compute_hash(self, node: CaseNode, parent_hash: str | None):
        parent = parent_hash or "0" * 64
        self_payload = json.dumps({
            "id": node.id,
            "type": node.node_type,
            "data": node.data,
            "agent": node.source_agent,
            "tool": node.source_tool,
            "query": node.source_query,
            "created": node.created_at,
        }, sort_keys=True)
        node.node_hash = _hash(self_payload)
        node.chain_hash = _hash(parent, node.node_hash)

    def verify_chain(self, node_id: str) -> bool:
        """Verifica que la cadena hasta `node_id` es consistente.

        Comprueba dos cosas: que cada nodo es auto-consistente (su chain_hash
        cuadra con parent_hash + node_hash) y que los eslabones están unidos
        (cada parent_hash corresponde al chain_hash de un nodo real).
        """
        with self.session() as sess:
            node = sess.query(CaseNode).filter_by(id=node_id).first()
            if not node:
                return False
            if node.chain_hash != _hash(node.parent_hash, node.node_hash):
                return False
            current = node
            while current.parent_hash and current.parent_hash != "0" * 64:
                parent = sess.query(CaseNode).filter_by(chain_hash=current.parent_hash).first()
                if parent is None:
                    return False
                current = parent
            return True