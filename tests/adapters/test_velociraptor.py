"""Tests del adaptador de Velociraptor (sin servidor real)."""

import json
from types import SimpleNamespace

import pytest

from mamori.adapters.velociraptor import VelociraptorAdapter
from mamori.adapters.velociraptor.client import (
    VelociraptorBadResponseError,
    VelociraptorTransportError,
    assert_readonly_vql,
)

# ── Doble de prueba del canal gRPC ───────────────────────────────────────────

def _ns(**kw):
    return SimpleNamespace(**kw)


class _FakeStub:
    def __init__(self, responses):
        self.responses = responses
        self.requests = []

    def Query(self, request):
        self.requests.append(request)
        yield from self.responses


class _FakeResponse:
    def __init__(self, response="", columns=(), log=""):
        self.Response = response
        self.Columns = columns
        self.log = log


def _make_adapter(responses=()):
    adapter = VelociraptorAdapter(api_config="api.config.yaml")
    stub = _FakeStub(list(responses))
    adapter._stub = stub
    adapter._api_pb2 = SimpleNamespace(VQLRequest=_ns, VQLCollectorArgs=_ns)
    return adapter, stub


# ── Guarda de solo lectura ───────────────────────────────────────────────────

class TestVQLGuard:
    @pytest.mark.parametrize("vql", [
        "SELECT * FROM pslist()",
        "select * from info()",
        "# hunting de procesos\nSELECT Pid, Name FROM pslist()",
        ("LET _ <= SELECT * FROM watch_monitoring(artifact='System.Flow.Completion') "
         "LIMIT 1\nSELECT * FROM source(flow_id='H.1')"),
    ])
    def test_readonly_queries_allowed(self, vql):
        assert_readonly_vql(vql)  # no debe lanzar

    @pytest.mark.parametrize("vql", [
        "DELETE FROM clients()",
        "INSERT INTO x VALUES (1)",
        "SELECT * FROM hunt(artifacts='Generic.Detection.Yara.Glob')",
        "SELECT HUNT(artifacts='x') FROM scope()",
        "LET c <= collect_client(client_id='C.x', artifacts='Generic.Client.Info')",
        "SELECT upload(file='steal.txt') FROM info()",
        "SELECT * FROM execve(program='calc.exe')",
        "SELECT * FROM info() WHERE x IN (SELECT http_client(url='http://evil'))",
    ])
    def test_effectful_queries_denied(self, vql):
        with pytest.raises(PermissionError, match="nivel 0"):
            assert_readonly_vql(vql)


# ── run_vql / read ────────────────────────────────────────────────────────────

class TestRunVql:
    def test_parses_rows_columns_and_logs(self):
        responses = [
            _FakeResponse(
                response=json.dumps([{"Pid": 4, "Name": "lsass.exe"}]),
                columns=["Pid", "Name"],
            ),
            _FakeResponse(log="Query complete"),
        ]
        adapter, _ = _make_adapter(responses)
        result = adapter.run_vql("SELECT Pid, Name FROM pslist()")
        assert result["rows"] == [{"Pid": 4, "Name": "lsass.exe"}]
        assert result["columns"] == ["Pid", "Name"]
        assert result["logs"] == ["Query complete"]

    def test_builds_request_like_pyvelociraptor(self):
        adapter, stub = _make_adapter()
        adapter.run_vql("SELECT * FROM pslist()", env={"Host": "web1"})
        req = stub.requests[0]
        assert req.Query[0].VQL == "SELECT * FROM pslist()"
        assert req.Query[0].Name == "mamori"
        assert req.env == [{"key": "Host", "value": "web1"}]
        assert req.org_id == ""
        assert req.max_row == 100

    def test_read_sends_params_as_env(self):
        adapter, stub = _make_adapter()
        adapter.read("SELECT * FROM pslist() WHERE Host = $Host", params={"Host": "web1"})
        assert stub.requests[0].env == [{"key": "Host", "value": "web1"}]

    def test_guard_runs_before_touching_the_stub(self):
        adapter, stub = _make_adapter()
        with pytest.raises(PermissionError):
            adapter.run_vql("DELETE FROM clients()")
        assert stub.requests == []

    def test_write_denied(self):
        adapter, _ = _make_adapter()
        with pytest.raises(PermissionError, match="escritura"):
            adapter.write(action="isolate")


# ── Denegaciones tipadas del canal (espejo de la capa Live de Blood) ────────


class TestTypedDenials:
    def test_sin_api_config_deniega(self):
        adapter = VelociraptorAdapter(api_config="")
        with pytest.raises(VelociraptorTransportError, match="sin api_config"):
            adapter.run_vql("SELECT * FROM pslist()")

    def test_timeout_cero_deniega(self):
        adapter = VelociraptorAdapter(api_config="api.config.yaml", timeout=0)
        with pytest.raises(VelociraptorTransportError, match="tope explícito"):
            adapter.run_vql("SELECT * FROM pslist()")

    def test_respuesta_ilegible_deniega(self):
        adapter, _ = _make_adapter([_FakeResponse(response="esto no es json")])
        with pytest.raises(VelociraptorBadResponseError, match="JSON legible"):
            adapter.run_vql("SELECT * FROM pslist()")

    def test_fila_que_no_es_objeto_deniega(self):
        adapter, _ = _make_adapter([_FakeResponse(response="[1, 2]")])
        with pytest.raises(VelociraptorBadResponseError, match="no es un objeto"):
            adapter.run_vql("SELECT * FROM pslist()")
