"""Adaptador de Velociraptor para hunting de hosts (nivel 0: solo lectura).

La API pública de Velociraptor es gRPC con mutual TLS (método ``Query``,
certificado emitido por la CA de Velociraptor); la API REST del servidor es
interna de la GUI, no es pública ni estable y requiere un flujo OAuth2
(docs oficiales). Por eso este adaptador usa ``pyvelociraptor`` (el binding
oficial de Python) en lugar de HTTP.

Genera la configuración del cliente con el rol de mínimo privilegio::

    velociraptor --config server.config.yaml config api_client \
        --name mamori --role reader,api api.config.yaml

Ese fichero contiene la clave privada del cliente: mantenlo fuera del repo
y fuera del contexto del LLM (modelo de amenazas, compromiso de credenciales).

Seguridad: ``run_vql()`` rechaza VQL que no sea de solo lectura. Ojo: VQL
puede programar acciones dentro de un SELECT (``hunt()``,
``collect_client()``, ``upload()``, ``execve()``, ``http_client()``...), así
que la lista de bloqueo es defensa en profundidad; la defensa real es el rol
del certificado y el motor de políticas de Mamori.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from mamori.adapters.cliente import BaseAdapter

# Funciones de VQL con efectos: programan colecciones, suben ficheros,
# ejecutan programas o llan la red desde el servidor.
_EFFECTFUL_VQL_RE = re.compile(
    r"\b(?:hunt|collect_client|collect_artifact|upload|execve|execve_program|"
    r"http_client|shell_exec|system)\s*\(",
    re.IGNORECASE,
)
_QUERY_START_RE = re.compile(r"^(?:SELECT|LET)\b", re.IGNORECASE)


def assert_readonly_vql(vql: str) -> None:
    """Lanza ``PermissionError`` si `vql` no es una consulta de solo lectura."""
    query = vql.lstrip()
    while query.startswith("#"):  # saltar comentarios iniciales
        newline = query.find("\n")
        if newline == -1:
            query = ""
            break
        query = query[newline + 1 :].lstrip()
    if not _QUERY_START_RE.match(query):
        raise PermissionError(
            "Velociraptor (nivel 0): solo se permiten consultas SELECT/LET de solo lectura."
        )
    if _EFFECTFUL_VQL_RE.search(vql):
        raise PermissionError(
            "Velociraptor (nivel 0): la consulta contiene una función con efectos "
            "(hunt/collect/upload/exec/red). Solo se permite leer telemetría."
        )


class VelociraptorAdapter(BaseAdapter):
    """Adaptador de solo lectura de Velociraptor vía su API gRPC."""

    def __init__(
        self,
        api_config: str | Path,
        org_id: str = "",
        timeout: int = 60,
        max_row: int = 100,
    ):
        self.api_config = str(api_config)
        self.org_id = org_id
        self.timeout = timeout
        self.max_row = max_row
        self._channel = None
        self._stub = None
        self._api_pb2 = None

    def _connect(self):
        """Abre el canal gRPC de forma perezosa. Los tests sustituyen
        ``_stub`` y ``_api_pb2`` directamente."""
        if self._stub is None:
            try:
                import grpc  # type: ignore[import-untyped]
                import pyvelociraptor  # type: ignore[import-not-found]
                from pyvelociraptor import api_pb2, api_pb2_grpc  # type: ignore[import-not-found]
            except ImportError as exc:
                raise ImportError(
                    "El adaptador de Velociraptor necesita 'pyvelociraptor' y "
                    "'grpcio'. Instálalos con: pip install pyvelociraptor grpcio"
                ) from exc
            config = pyvelociraptor.LoadConfigFile(self.api_config)
            creds = grpc.ssl_channel_credentials(
                root_certificates=config["ca_certificate"].encode("utf8"),
                private_key=config["client_private_key"].encode("utf8"),
                certificate_chain=config["client_cert"].encode("utf8"),
            )
            # Requerida para conectar por IP con certificados autofirmados.
            options = (("grpc.ssl_target_name_override", "VelociraptorServer"),)
            self._channel = grpc.secure_channel(
                config["api_connection_string"], creds, options
            )
            self._stub = api_pb2_grpc.APIStub(self._channel)
            self._api_pb2 = api_pb2
        return self._stub

    def run_vql(self, vql: str, env: dict[str, str] | None = None) -> dict[str, Any]:
        """Ejecuta una consulta VQL de solo lectura y devuelve
        ``{"rows", "columns", "logs"}``."""
        assert_readonly_vql(vql)
        stub = self._connect()
        api_pb2 = self._api_pb2
        request = api_pb2.VQLCollectorArgs(
            org_id=self.org_id,
            max_wait=1,
            max_row=self.max_row,
            timeout=self.timeout,
            Query=[api_pb2.VQLRequest(Name="mamori", VQL=vql)],
            env=[{"key": k, "value": str(v)} for k, v in (env or {}).items()],
        )
        rows: list[Any] = []
        columns: list[str] = []
        logs: list[str] = []
        for response in stub.Query(request):
            if response.Response:
                # El payload llega como JSON: una lista de dicts con las
                # columnas como claves (el servidor preserva el orden).
                package = json.loads(response.Response)
                if isinstance(package, list):
                    rows.extend(package)
                else:
                    rows.append(package)
            if response.Columns:
                columns = list(response.Columns)
            if response.log:
                logs.append(response.log)
        return {"rows": rows, "columns": columns, "logs": logs}

    def read(self, query: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Ejecuta `query` (VQL). `params` se envía como Entorno VQL: los
        datos nunca se interpolan dentro de la consulta (inyección VQL)."""
        return self.run_vql(query, env=params)

    def close(self) -> None:
        if self._channel is not None:
            self._channel.close()
            self._channel = None
            self._stub = None
