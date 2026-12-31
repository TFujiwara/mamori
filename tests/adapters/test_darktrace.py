"""Tests del adaptador Darktrace (espejo de ``darktrace_tests.blood`` de
Blood).

Sin red: stub determinista que sustituye la costura ``_send`` (espejo de
``http.Client.Stub`` de Blood). Los KAT de firma se calcularon contra una
implementación de referencia independiente (Python hmac/hashlib con la misma
clave pública/privada de prueba): la firma viaja clavada al byte. El reloj
queda fijo (``_now_ns`` → epoch) → stamp "19700101T000000" (determinista).

Cubre: wire (firma HMAC-SHA1, bodies form, queries), normalización de
detecciones, despacho por registro externo y stacking con la capa
WazuhManager (el enrutado por registro vive en la capa envolvente).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import pytest

from mamori.adapters import darktrace as dt
from mamori.adapters.wazuh import WazuhConfig
from mamori.adapters.wazuh import client as wazuh_client
from mamori.adapters.wazuh.manager import (
    ActiveResponseConfig,
    WazuhManagerAdapter,
)
from mamori.detections import DetectionBadResponseError, DetectionUnreachableError

# ── Andamiaje ─────────────────────────────────────────────────────────────────


def _cfg() -> dt.DarktraceConfig:
    """Config de prueba (tokens de KAT; host sin barra final)."""
    return dt.DarktraceConfig(
        url="https://dt.test",
        public_token="test_public",
        private_token="private_test",
    )


def _cfg_empty() -> dt.DarktraceConfig:
    """Config vacía (denegar por defecto: sin URL/tokens no hay lecturas ni
    escrituras)."""
    return dt.DarktraceConfig(url="", public_token="", private_token="")


class _StubSend:
    """Stub determinista de la costura ``_send`` (espejo de Client.Stub):
    rutas (método, ruta exacta, status, cuerpo) y registro de peticiones."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.routes: list[tuple[str, str, int, bytes]] = []

    def route(self, method: str, path: str, status: int, body: str | bytes) -> None:
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        self.routes.append((method, path, status, raw))

    def __call__(self, method: str, url: str, **kwargs: Any) -> tuple[int, bytes]:
        self.requests.append(
            {
                "method": method,
                "url": url,
                "headers": dict(kwargs.get("headers") or {}),
                "body": kwargs.get("data", kwargs.get("json_body")),
            }
        )
        path = urlsplit(url).path
        for m, p, status, body in self.routes:
            if m == method and p == path:
                return status, body
        raise AssertionError(f"ruta no stubbeada: {method} {path}")


@pytest.fixture
def stub(monkeypatch: pytest.MonkeyPatch) -> _StubSend:
    s = _StubSend()
    monkeypatch.setattr(dt, "_send", s)
    # Reloj fijo (espejo de Clock.Fixed de Blood): stamp 19700101T000000.
    monkeypatch.setattr(dt, "_now_ns", lambda: 0)
    return s


# ── Configuración ─────────────────────────────────────────────────────────────


def test_la_configuracion_lee_el_entorno(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MAMORI_DARKTRACE_URL", "https://dt.test")
    monkeypatch.setenv("MAMORI_DARKTRACE_PUBLIC_TOKEN", "pub")
    monkeypatch.setenv("MAMORI_DARKTRACE_PRIVATE_TOKEN", "priv")
    monkeypatch.setenv("MAMORI_DARKTRACE_LOOKBACK", "3600")
    cfg = dt.darktrace_config_from_env()
    assert cfg.url == "https://dt.test"
    assert cfg.public_token == "pub"
    assert cfg.private_token == "priv"
    assert cfg.lookback_seconds == 3600
    # Sin entorno: configuración vacía (las capas fallan tipadas — nunca una
    # fuente inventada) y ventana de 24 h.
    for var in (
        "MAMORI_DARKTRACE_URL",
        "MAMORI_DARKTRACE_PUBLIC_TOKEN",
        "MAMORI_DARKTRACE_PRIVATE_TOKEN",
        "MAMORI_DARKTRACE_LOOKBACK",
    ):
        monkeypatch.delenv(var, raising=False)
    cfg = dt.darktrace_config_from_env()
    assert cfg.url == ""
    assert cfg.public_token == ""
    assert cfg.private_token == ""
    assert cfg.lookback_seconds == 86_400
    # Lookback ilegible: default documentado (no se adivina otro).
    monkeypatch.setenv("MAMORI_DARKTRACE_LOOKBACK", "abc")
    cfg = dt.darktrace_config_from_env()
    assert cfg.lookback_seconds == 86_400


# ── Firma (KAT al byte) ───────────────────────────────────────────────────────


def test_la_firma_hmac_sha1_casa_con_el_kat(stub: _StubSend) -> None:
    headers = dt.darktrace_headers(
        _cfg(), "/modelbreaches?minscore=0&starttime=1700000000"
    )
    assert len(headers) == 3
    assert headers["DTAPI-Token"] == "test_public"
    # Stamp UTC %Y%m%dT%H%M%S del reloj (epoch fijo en el fixture).
    assert headers["DTAPI-Date"] == "19700101T000000"
    # KAT: HMAC-SHA1 de "{ruta}\n{public}\n{stamp}" con la clave privada,
    # hex minúsculas (implementación de referencia independiente).
    assert headers["DTAPI-Signature"] == "9ab025612266d344b8f80a965ae6c1b16c3cc764"


# ── Lectura: GET /modelbreaches ───────────────────────────────────────────────


def test_get_model_breaches_consulta_la_ruta_exacta_firmada(stub: _StubSend) -> None:
    stub.route("GET", "/modelbreaches", 200, "[]")
    out = dt.get_model_breaches(_cfg(), 1_700_000_000, "0")
    assert out == "[]"
    assert len(stub.requests) == 1
    req = stub.requests[0]
    assert req["method"] == "GET"
    # Query en orden alfabético de parámetros (minscore < starttime).
    assert req["url"] == "https://dt.test/modelbreaches?minscore=0&starttime=1700000000"
    assert req["headers"]["DTAPI-Token"] == "test_public"
    assert req["headers"]["DTAPI-Date"] == "19700101T000000"
    # KAT de la firma de la query exacta enviada.
    assert req["headers"]["DTAPI-Signature"] == "9ab025612266d344b8f80a965ae6c1b16c3cc764"


def test_status_no_2xx_es_darktrace_http(stub: _StubSend) -> None:
    stub.route("GET", "/modelbreaches", 503, "unavailable")
    with pytest.raises(dt.DarktraceHttpError) as exc_info:
        dt.get_model_breaches(_cfg(), 1_700_000_000, "0")
    assert exc_info.value.status == 503


# ── Normalización de detecciones ──────────────────────────────────────────────


def test_normalize_model_breaches_normaliza_con_procedencia() -> None:
    text = (
        '[{"pbid": "pb-1", "time": 1704067200000, "score": 85, '
        '"device": {"did": "007", "hostname": "prod-web", "ip": "10.0.0.5", '
        '"macaddress": "aa:bb:cc:dd:ee:ff"}, '
        '"model": {"then": {"name": "Data Exfiltration", "pid": "m-1", "priority": 9}}}]'
    )
    dets = dt.normalize_model_breaches(text)
    assert len(dets) == 1
    d = dets[0]
    assert d.source == "darktrace"
    assert d.kind == "model_breach"
    assert d.ref_id == "pb-1"
    # Objetivo: solo identificadores citados por la fuente (did primero).
    assert "did=007" in d.target
    assert "prod-web" in d.target
    assert "10.0.0.5" in d.target
    # Resumen: modelo + score tal como los reportó la fuente.
    assert "Data Exfiltration" in d.summary
    assert "85" in d.summary
    # epoch ms → UTC ISO 8601 (1704067200000 = 2024-01-01T00:00:00Z).
    assert d.timestamp == "2024-01-01T00:00:00Z"
    # Evidencia: el JSON crudo de la detección.
    assert "pb-1" in d.evidence


def test_normalize_no_inventa_identidad_campos_ausentes_quedan_vacios() -> None:
    dets = dt.normalize_model_breaches('[{"pbid": "pb-2"}]')
    assert len(dets) == 1
    d = dets[0]
    assert d.ref_id == "pb-2"
    assert d.target == ""
    assert d.summary == ""
    assert d.timestamp == ""


def test_normalize_deniega_por_defecto_json_roto_o_root_no_array() -> None:
    with pytest.raises(DetectionBadResponseError):
        dt.normalize_model_breaches("no-es-json")
    with pytest.raises(DetectionBadResponseError):
        dt.normalize_model_breaches('{"a": 1}')


# ── Escritura: Antigena manual y tags (wire firmado) ──────────────────────────


def test_manual_antigena_action_envia_el_form_firmado_exactamente(
    stub: _StubSend,
) -> None:
    stub.route(
        "POST", "/antigena/manual", 200, '{"codeid": "C-1", "message": "accepted"}'
    )
    out = dt.manual_antigena_action(
        _cfg(),
        dt.ManualAntigenaRequest(
            did="007", action="connection", duration="600", reason="manual test"
        ),
    )
    assert out == '{"codeid": "C-1", "message": "accepted"}'
    assert len(stub.requests) == 1
    req = stub.requests[0]
    assert req["method"] == "POST"
    assert req["url"] == "https://dt.test/antigena/manual"
    # Body form-urlencoded, claves en orden alfabético; la firma cubre
    # exactamente el cuerpo enviado como query (un cuerpo JSON fallaría con
    # API INVALID SIGNATURE).
    assert req["body"] == "action=connection&did=007&duration=600&reason=manual+test"
    assert req["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    # KAT de la firma del cuerpo exacto enviado.
    assert req["headers"]["DTAPI-Signature"] == "d648d4356278188e7142750f7ec0fa666499d278"


def test_manual_antigena_action_omite_reason_ausente_cuerpo_y_firma(
    stub: _StubSend,
) -> None:
    stub.route("POST", "/antigena/manual", 200, "{}")
    dt.manual_antigena_action(
        _cfg(),
        dt.ManualAntigenaRequest(did="007", action="quarantine", duration="60"),
    )
    req = stub.requests[0]
    # reason ausente → el par se omite en cuerpo y firma.
    assert req["body"] == "action=quarantine&did=007&duration=60"
    assert req["headers"]["DTAPI-Date"] == "19700101T000000"
    # KAT de la firma del cuerpo sin reason.
    assert req["headers"]["DTAPI-Signature"] == "11473be001e47e8fe61e0d5a3de6dfb096c0f055"


def test_tag_device_envia_el_form_firmado_duration_opcional(stub: _StubSend) -> None:
    stub.route("POST", "/tags/entities", 200, "{}")
    dt.tag_device(_cfg(), "Active Threat", "007", "")
    req = stub.requests[0]
    assert req["method"] == "POST"
    assert req["url"] == "https://dt.test/tags/entities"
    # duration ausente → el par se omite (did, tag).
    assert req["body"] == "did=007&tag=Active+Threat"
    # KAT de la firma del body exacto enviado.
    assert req["headers"]["DTAPI-Signature"] == "63fdb7debae45327f8a8e1850e036ee52855b77b"


def test_untag_device_borra_el_tag_con_la_query_firmada(stub: _StubSend) -> None:
    stub.route("DELETE", "/tags/entities", 200, "{}")
    dt.untag_device(_cfg(), "Active Threat", "007")
    assert len(stub.requests) == 1
    req = stub.requests[0]
    assert req["method"] == "DELETE"
    # DELETE sin body: la query viaja firmada tal como se envía (component
    # percent-encoding: espacio → %20).
    assert req["url"] == "https://dt.test/tags/entities?did=007&tag=Active%20Threat"
    # KAT de la firma de la query exacta.
    assert req["headers"]["DTAPI-Signature"] == "83cd2ca067db98a3b386cab59e91e6af9dcb4901"


# ── Fuente de detecciones (capa de producción) ────────────────────────────────


def test_la_fuente_sin_configuracion_falla_unreachable() -> None:
    # Denegar por defecto: sin URL/tokens no hay lecturas (nunca una fuente
    # inventada ni un vacío fingido).
    source = dt.DarktraceDetectionSource(_cfg_empty())
    with pytest.raises(DetectionUnreachableError):
        source.detections()


def test_la_fuente_trae_las_detecciones_de_la_ventana(stub: _StubSend) -> None:
    stub.route(
        "GET",
        "/modelbreaches",
        200,
        '[{"pbid": "pb-9", "score": 50, "device": {"did": "009"}}]',
    )
    dets = dt.DarktraceDetectionSource(_cfg()).detections()
    assert len(dets) == 1
    assert dets[0].ref_id == "pb-9"
    assert "did=009" in dets[0].target
    # minscore=0: todas las detecciones de la ventana (el modelo interpreta
    # la severidad; el adaptador no filtra ni valora). Reloj fijo → starttime 0.
    assert len(stub.requests) == 1
    assert (
        stub.requests[0]["url"] == "https://dt.test/modelbreaches?minscore=0&starttime=0"
    )


def test_la_fuente_traduce_errores_del_manager_a_detection_error(
    stub: _StubSend,
) -> None:
    # status no-2xx → Unreachable (nunca un vacío que parezca «sin
    # detecciones»).
    stub.route("GET", "/modelbreaches", 503, "unavailable")
    with pytest.raises(DetectionUnreachableError):
        dt.DarktraceDetectionSource(_cfg()).detections()
    # JSON ilegible → BadResponse.
    stub.routes.clear()
    stub.requests.clear()
    stub.route("GET", "/modelbreaches", 200, "no-es-json")
    with pytest.raises(DetectionBadResponseError):
        dt.DarktraceDetectionSource(_cfg()).detections()


# ── Despacho por registro externo ─────────────────────────────────────────────


def test_block_traffic_despacha_post_antigena_manual(stub: _StubSend) -> None:
    stub.route(
        "POST", "/antigena/manual", 200, '{"codeid": "C-77", "message": "accepted"}'
    )
    params = {"action": "connection", "duration": "600", "reason": "exfiltración"}
    out = dt.darktrace_write(_cfg(), "darktrace_block_traffic", "007", params)
    # Resultado honesto: el API aceptó la petición (2xx); no se afirma más.
    assert out["action_type"] == "darktrace_block_traffic"
    assert out["target"] == "007"
    assert out["outcome"] == "accepted"
    assert out["codeid"] == "C-77"
    assert out["message"] == "accepted"
    assert len(stub.requests) == 1
    assert stub.requests[0]["url"] == "https://dt.test/antigena/manual"


def test_tag_untag_despachan_por_registro_wire_de_tags(stub: _StubSend) -> None:
    stub.route("POST", "/tags/entities", 200, "{}")
    stub.route("DELETE", "/tags/entities", 200, "{}")
    tagged = dt.darktrace_write(
        _cfg(), "darktrace_tag_device", "007", {"tag": "Active Threat"}
    )
    assert tagged["action_type"] == "darktrace_tag_device"
    assert tagged["outcome"] == "accepted"
    untagged = dt.darktrace_write(
        _cfg(), "darktrace_untag_device", "007", {"tag": "Active Threat"}
    )
    assert untagged["action_type"] == "darktrace_untag_device"
    assert untagged["outcome"] == "accepted"
    assert len(stub.requests) == 2
    assert stub.requests[0]["method"] == "POST"
    assert stub.requests[1]["method"] == "DELETE"


def test_la_escritura_externa_deniega_por_defecto_datos_faltantes_o_registro(
    stub: _StubSend,
) -> None:
    # Sin configuración (host/tokens ausentes): WriteDenied.
    with pytest.raises(dt.DarktraceWriteDeniedError):
        dt.darktrace_write(_cfg_empty(), "darktrace_block_traffic", "007", {})
    # did vacío: no se adivina el objetivo.
    with pytest.raises(dt.DarktraceWriteDeniedError):
        dt.darktrace_write(_cfg(), "darktrace_block_traffic", "", {})
    # duration 0: un bloqueo sin duración explícita no se despacha.
    with pytest.raises(dt.DarktraceWriteDeniedError):
        dt.darktrace_write(_cfg(), "darktrace_block_traffic", "007", {"duration": "0"})
    # duration ilegible.
    with pytest.raises(dt.DarktraceWriteDeniedError):
        dt.darktrace_write(_cfg(), "darktrace_block_traffic", "007", {"duration": "abc"})
    # Acción de Antigena desconocida.
    with pytest.raises(dt.DarktraceWriteDeniedError):
        dt.darktrace_write(
            _cfg(),
            "darktrace_block_traffic",
            "007",
            {"action": "borrar_todo", "duration": "600"},
        )
    # tag sin tag en params.
    with pytest.raises(dt.DarktraceWriteDeniedError):
        dt.darktrace_write(_cfg(), "darktrace_tag_device", "007", {})
    # Tipo fuera del registro externo.
    with pytest.raises(dt.DarktraceWriteDeniedError):
        dt.darktrace_write(_cfg(), "borrar_ledger", "007", {})
    # Sin red: ninguna petición salió.
    assert stub.requests == []


# ── Stacking: DarktraceAdapter envuelve a WazuhManager (enrutado por registro) ─


def _wazuh_cfg() -> WazuhConfig:
    """Config Wazuh de prueba (para la capa encerrante del stacking)."""
    return WazuhConfig(host="wazuh.local")


def _ar_cfg() -> ActiveResponseConfig:
    """Config de active-response de prueba: forward con defaults stock."""
    return ActiveResponseConfig(
        isolate="host-isolation",
        unisolate="",
        block="firewall-drop",
        unblock="",
        disable_account="disable-account",
        enable_account="",
        honeypot_deploy="",
        honeypot_retire="",
    )


def test_el_adaptador_enruta_por_registro_y_delega_el_resto(
    stub: _StubSend, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Capa encerrante (Wazuh, sin cambios) + envolvente (Darktrace): el
    # enrutado por registro vive en la capa envolvente. Adaptación Python: el
    # ABC fija el tipo por adaptador, así que build_darktrace_registry monta
    # uno por tipo despachable encima del registro interior.
    wazuh_stub = _StubSend()
    monkeypatch.setattr(wazuh_client, "_send", wazuh_stub)
    wazuh_stub.route("POST", "/security/user/auth", 200, '{"data": {"token": "T"}}')
    wazuh_stub.route("PUT", "/active-response", 200, '{"message": "ok"}')
    stub.route("POST", "/antigena/manual", 200, '{"codeid": "C-1"}')
    stub.route("DELETE", "/tags/entities", 200, "{}")

    inner = {"isolate_host": WazuhManagerAdapter(_wazuh_cfg(), _ar_cfg(), "isolate_host")}
    registry = dt.build_darktrace_registry(_cfg(), inner)

    # Tipo externo: enruta a Darktrace (POST /antigena/manual), no a Wazuh.
    ext = registry["darktrace_block_traffic"].execute(
        "007", {"action": "connection", "duration": "600"}
    )
    assert ext["outcome"] == "accepted"
    assert len(stub.requests) == 1
    assert stub.requests[0]["url"] == "https://dt.test/antigena/manual"

    # Tipo de contención: se delega a la capa encerrante (auth Wazuh +
    # PUT /active-response) — el envolvente no lo intercepta.
    registry["isolate_host"].execute("001", {})
    assert len(wazuh_stub.requests) == 2
    assert wazuh_stub.requests[0]["url"] == "https://wazuh.local:55000/security/user/auth"
    assert wazuh_stub.requests[1]["url"] == "https://wazuh.local:55000/active-response"

    # Tipo fuera del registro externo: la capa rechaza la construcción
    # (espejo del NoAdapter de Blood — en Python la denegación es en la
    # construcción del adaptador).
    with pytest.raises(ValueError, match="registro externo"):
        dt.DarktraceAdapter(_cfg(), "delete_everything")

    # reverse de una acción externa no reversible: denegación tipada (el
    # desbloqueo manual en el panel es la decisión documentada).
    with pytest.raises(dt.DarktraceWriteDeniedError, match="no tiene inversa"):
        registry["darktrace_block_traffic"].reverse("007", {})

    # reverse de una acción externa reversible: enruta a la inversa del
    # registro (DELETE /tags/entities — simetría mutua).
    registry["darktrace_tag_device"].reverse("007", {"tag": "Active Threat"})
    last = stub.requests[-1]
    assert last["method"] == "DELETE"
    assert last["url"] == "https://dt.test/tags/entities?did=007&tag=Active%20Threat"
