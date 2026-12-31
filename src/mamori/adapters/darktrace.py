"""Adaptador de Darktrace — lectura de model breaches (detecciones NDR) y
escritura de respuestas Antigena/RESPOND (bloqueo de tráfico, asignación y
retiro de tags) sobre el panel de Darktrace.

Autenticación (verificada contra fuentes de referencia — guía oficial del
API, SDK de referencia e integraciones Demisto/Splunk): firma HMAC-SHA1 de
"{ruta}\\n{token_public}\\n{fecha UTC %Y%m%dT%H%M%S}" con la clave privada
(hex minúsculas); headers DTAPI-Token, DTAPI-Date y DTAPI-Signature.
DTAPI-Date debe estar a ≤30 minutos de la hora del sistema Darktrace (un
reloj desviado falla la firma: se surfacea, no se finge). Los POST van
form-urlencoded y la firma cubre exactamente el cuerpo enviado (un cuerpo
JSON falla con API INVALID SIGNATURE); las queries se firman tal como se
envían (la guía manda añadir cada parámetro POST al query string firmado).

La clave privada nunca sale de este módulo: no se loguea, no se devuelve en
resultados ni se incluye en trazas.

Denegar por defecto: sin configuración completa no hay lecturas ni
escrituras; los tipos fuera del registro externo se rechazan en la
construcción del adaptador (espejo del NoAdapter de Blood) — el resto los
despacha la capa encerrante (WazuhManager, sin cambios).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, quote_plus

from mamori.adapters.action.base import ActionAdapter
from mamori.core.action import (
    get_external_spec,
    is_external_reversible,
)
from mamori.detections import (
    DetectionBadResponseError,
    DetectionUnreachableError,
    ExternalDetection,
)

#: Timeout del transporte vivo (segundos).
DEFAULT_TIMEOUT = 30.0


# ---------------------------------------------------------------------------
# Errores tipados (denegar por defecto)
# ---------------------------------------------------------------------------


class DarktraceError(Exception):
    """Error del adaptador Darktrace (tipados: denegar por defecto)."""


class DarktraceHttpError(DarktraceError):
    """El manager respondió con un status no-2xx (espejo de
    ``DarktraceError.Http`` de Blood)."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


class DarktraceBadResponseError(DarktraceError):
    """La respuesta no es JSON/UTF-8 legible (espejo de
    ``DarktraceError.BadResponse`` de Blood)."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


class DarktraceUnreachableError(DarktraceError):
    """No se pudo contactar al manager o la operación está vedada por
    configuración (espejo de ``DarktraceError.Unreachable`` de Blood)."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


class DarktraceWriteDeniedError(DarktraceError):
    """La escritura no se despacha (datos faltantes, fuera del registro o
    duración ausente/ilegible; espejo de ``DarktraceError.WriteDenied`` de
    Blood)."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


class DarktraceTransportError(DarktraceError):
    """Fallo de red contra el manager (espejo de ``http.ClientError`` de
    Blood, que en Python queda bajo el paraguas tipado del adaptador)."""


class DarktraceRequestError(DarktraceTransportError):
    """No se pudo contactar al manager Darktrace (espejo de
    ``http.ClientError.Request``)."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


class DarktraceResponseError(DarktraceTransportError):
    """Respuesta de red ilegible del manager (espejo de
    ``http.ClientError.Response``)."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DarktraceConfig:
    """Configuración del adaptador Darktrace."""

    #: URL base del manager (p. ej. https://instance.cloud.darktrace.com; la
    #: barra final es opcional).
    url: str
    #: Token público (header DTAPI-Token).
    public_token: str
    #: Token privado (firma HMAC-SHA1; secreto — no sale del módulo).
    private_token: str
    #: Ventana de lectura de detecciones en segundos (default 24 h).
    lookback_seconds: int = 86_400


def darktrace_config_from_env() -> DarktraceConfig:
    """Configuración leída del entorno (``MAMORI_DARKTRACE_*``). Sin
    entorno: configuración vacía (las capas fallan tipadas — nunca una fuente
    inventada) y ventana de 24 h. Lookback ilegible: default documentado (no
    se adivina otro)."""

    def _var(name: str) -> str:
        return os.environ.get(name, "") or ""

    lookback_raw = _var("MAMORI_DARKTRACE_LOOKBACK")
    lookback = 86_400
    if lookback_raw.isdigit():
        lookback = int(lookback_raw)
    return DarktraceConfig(
        url=_var("MAMORI_DARKTRACE_URL"),
        public_token=_var("MAMORI_DARKTRACE_PUBLIC_TOKEN"),
        private_token=_var("MAMORI_DARKTRACE_PRIVATE_TOKEN"),
        lookback_seconds=lookback,
    )


# ---------------------------------------------------------------------------
# Firma (HMAC-SHA1 + stamp UTC %Y%m%dT%H%M%S)
# ---------------------------------------------------------------------------


def _now_ns() -> int:
    """Wall-clock del sistema en nanosegundos (costura del reloj — espejo de
    ``std.sys.Clock`` de Blood; las pruebas la sustituyen por un epoch fijo
    determinista)."""
    return int(time.time() * 1_000_000_000)


def _utc_stamp(ns: int) -> str:
    """Stamp UTC ``%Y%m%dT%H%M%S`` (el formato que exige la firma de
    Darktrace). Reloj por delante de 1970 → "" (quien llama falla tipado:
    nunca se finge una fecha)."""
    if ns < 0:
        return ""
    return datetime.fromtimestamp(ns // 1_000_000_000, tz=UTC).strftime(
        "%Y%m%dT%H%M%S"
    )


def darktrace_headers(cfg: DarktraceConfig, signed_path: str) -> dict[str, str]:
    """Headers de autenticación Darktrace para una ruta firmada (path+query
    tal como viaja; para POST form, el cuerpo urlencoded cuenta como query —
    la guía del API manda firmar cada parámetro POST como si fuera query).

    La firma es HMAC-SHA1 de "{ruta}\\n{public}\\n{stamp}" con la clave
    privada; la clave no sale de este módulo."""
    stamp = _utc_stamp(_now_ns())
    if not stamp:
        raise DarktraceUnreachableError(
            "el reloj del sistema no permite firmar (wall clock por delante "
            "de 1970): Darktrace rechazaría la firma"
        )
    to_sign = f"{signed_path}\n{cfg.public_token}\n{stamp}"
    mac = hmac.new(
        cfg.private_token.encode("utf-8"), to_sign.encode("utf-8"), hashlib.sha1
    )
    return {
        "DTAPI-Token": cfg.public_token,
        "DTAPI-Date": stamp,
        "DTAPI-Signature": mac.hexdigest(),
    }


def _url(cfg: DarktraceConfig, path: str) -> str:
    """URL completa: base (sin barra final) + path."""
    base = cfg.url
    trimmed = base.removesuffix("/")
    return trimmed + path


def _send(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: str | None = None,
) -> tuple[int, bytes]:
    """Transporte vivo (httpx) — espejo de la capa ``http.Client`` de Blood.

    Las pruebas sustituyen esta costura por un stub determinista (sin red).
    Los fallos de red son tipados: fase de conexión → ``DarktraceRequestError``;
    fase de respuesta → ``DarktraceResponseError`` (espejo de
    ``http.ClientError``)."""
    import httpx

    try:
        resp = httpx.request(
            method,
            url,
            headers=headers,
            data=data,
            timeout=DEFAULT_TIMEOUT,
        )
    except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
        raise DarktraceRequestError(
            f"no se pudo contactar al manager Darktrace: {exc}"
        ) from exc
    except httpx.HTTPError as exc:
        raise DarktraceResponseError(
            f"respuesta de red ilegible del manager Darktrace: {exc}"
        ) from exc
    return resp.status_code, resp.content


def _text(status: int, body: bytes) -> str:
    """Cuerpo de respuesta legible: status no-2xx → Http; cuerpo no-UTF8 →
    BadResponse (misma disciplina que el adaptador Wazuh)."""
    if not 200 <= status < 300:
        raise DarktraceHttpError(
            status, f"el manager Darktrace respondió con status {status}"
        )
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DarktraceBadResponseError(
            "el cuerpo de la respuesta no es UTF-8"
        ) from exc


# ---------------------------------------------------------------------------
# Lectura: model breaches (detecciones)
# ---------------------------------------------------------------------------


def get_model_breaches(cfg: DarktraceConfig, starttime: int, min_score: str) -> str:
    """GET /modelbreaches — detecciones de la ventana dada. La query se firma
    tal como se envía (parámetros en orden alfabético: minscore < starttime)."""
    path = f"/modelbreaches?minscore={quote(str(min_score), safe='')}&starttime={starttime}"
    headers = darktrace_headers(cfg, path)
    url = _url(cfg, path)
    status, body = _send("GET", url, headers=headers)
    return _text(status, body)


def _node_text(node: dict[str, Any], key: str) -> str:
    """Texto de un campo JSON: cadena tal cual; si no, el texto crudo del
    valor (cubre números como pbid/score/did/time sin reimprimirlos)."""
    value = node.get(key)
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    return json.dumps(value, ensure_ascii=False)


def _ms_to_iso(ms: int) -> str:
    """epoch ms → UTC ISO 8601 ("YYYY-MM-DDTHH:MM:SSZ"); ausente/negativo →
    "" (nunca se inventa una hora)."""
    if ms <= 0:
        return ""
    return datetime.fromtimestamp(ms // 1000, tz=UTC).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def normalize_model_breaches(text: str) -> list[ExternalDetection]:
    """Normaliza la respuesta de GET /modelbreaches (array JSON) a detecciones
    externas: solo lo que la fuente reporta (los campos ausentes quedan
    vacíos — nunca se inventa identidad, IP ni indicadores). Denegar por
    defecto: respuesta no-JSON o root no-array es BadResponse."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise DetectionBadResponseError(
            "la respuesta de /modelbreaches no es JSON válido"
        ) from exc
    if not isinstance(doc, list):
        raise DetectionBadResponseError("la respuesta de /modelbreaches no es un array")
    out: list[ExternalDetection] = []
    for item in doc:
        if not isinstance(item, dict):
            continue
        # Dispositivo reportado (si la fuente lo da; sin dispositivo, los
        # identificadores quedan vacíos — no se inventa identidad).
        device = item.get("device")
        if not isinstance(device, dict):
            device = {}
        did = _node_text(device, "did")
        hostname = _node_text(device, "hostname")
        ip = _node_text(device, "ip")
        # Modelo que saltó (si la fuente lo da).
        model = item.get("model")
        model_then = model.get("then") if isinstance(model, dict) else None
        if not isinstance(model_then, dict):
            model_then = {}
        model_name = _node_text(model_then, "name")
        # Objetivo: solo identificadores citados (did primero: es lo que exige
        # una respuesta Antigena sobre el dispositivo).
        target_parts: list[str] = []
        if did:
            target_parts.append(f"did={did}")
        if hostname:
            target_parts.append(hostname)
        if ip:
            target_parts.append(ip)
        target = " · ".join(target_parts)
        # Resumen: modelo + score tal como los reportó la fuente.
        score = _node_text(item, "score")
        summary_parts: list[str] = []
        if model_name:
            summary_parts.append(f"modelo '{model_name}'")
        if score:
            summary_parts.append(f"score {score}")
        summary = " · ".join(summary_parts)
        # Hora reportada (epoch ms → UTC ISO cuando es legible).
        time_ms = item.get("time")
        if not isinstance(time_ms, int) or isinstance(time_ms, bool):
            time_ms = 0
        timestamp = _ms_to_iso(time_ms) if time_ms > 0 else ""
        out.append(
            ExternalDetection(
                source="darktrace",
                kind="model_breach",
                ref_id=_node_text(item, "pbid"),
                target=target,
                summary=summary,
                timestamp=timestamp,
                evidence=json.dumps(item, ensure_ascii=False),
            )
        )
    return out


# ---------------------------------------------------------------------------
# Escritura: Antigena manual y tags
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ManualAntigenaRequest:
    """Campos de la petición de Antigena manual. Agrupados en un struct con
    nombre: cuatro strings adyacentes (did, action, duration, reason) son
    fáciles de transponer en la llamada, y una transposición aquí se firma y
    se envía tal cual al API."""

    #: Identificador del dispositivo (did) sobre el que actúa.
    did: str
    #: Acción de Antigena: "connection" (bloquear tráfico) o "quarantine".
    action: str
    #: Duración de la acción en segundos (entero positivo; el registro la
    #: exige explícita — un "para siempre" implícito no es decisión suya).
    duration: str
    #: Justificación opcional; si falta, el par se omite en cuerpo y firma.
    reason: str = ""


def _require_positive_secs(raw: str, field: str) -> int:
    """Valida un campo de segundos > 0 (un bloqueo sin duración explícita no
    se despacha: las acciones de Antigena expiran por duración y un "para
    siempre" implícito no es una decisión del registro)."""
    if not raw.isdigit():
        raise DarktraceWriteDeniedError(
            f"{field} ilegible ('{raw}'): se exige un entero de segundos > 0"
        )
    if int(raw) == 0:
        raise DarktraceWriteDeniedError(
            f"{field} debe ser > 0 segundos (un bloqueo sin duración explícita "
            "no se despacha)"
        )
    return int(raw)


def manual_antigena_action(cfg: DarktraceConfig, req: ManualAntigenaRequest) -> str:
    """POST /antigena/manual — acción manual de RESPOND/Antigena sobre un
    dispositivo (did). El cuerpo va form-urlencoded en orden alfabético de
    claves (action < did < duration < reason) y la firma cubre exactamente el
    cuerpo enviado como query. ``reason`` opcional: si falta, el par se omite
    en cuerpo y firma."""
    body = (
        f"action={quote_plus(req.action)}"
        f"&did={quote_plus(req.did)}"
        f"&duration={quote_plus(req.duration)}"
    )
    if req.reason:
        body += f"&reason={quote_plus(req.reason)}"
    signed = f"/antigena/manual?{body}"
    headers = darktrace_headers(cfg, signed)
    headers["Content-Type"] = "application/x-www-form-urlencoded"
    status, resp_body = _send(
        "POST", _url(cfg, "/antigena/manual"), headers=headers, data=body
    )
    return _text(status, resp_body)


def tag_device(cfg: DarktraceConfig, tag: str, did: str, duration: str = "") -> str:
    """POST /tags/entities — asigna un tag a un dispositivo (el tag es lo que
    consumen las políticas de Antigena). ``duration`` opcional (segundos; si
    falta, el par se omite en cuerpo y firma)."""
    body = f"did={quote_plus(did)}"
    if duration:
        body += f"&duration={quote_plus(duration)}"
    body += f"&tag={quote_plus(tag)}"
    signed = f"/tags/entities?{body}"
    headers = darktrace_headers(cfg, signed)
    headers["Content-Type"] = "application/x-www-form-urlencoded"
    status, resp_body = _send(
        "POST", _url(cfg, "/tags/entities"), headers=headers, data=body
    )
    return _text(status, resp_body)


def untag_device(cfg: DarktraceConfig, tag: str, did: str) -> str:
    """DELETE /tags/entities — retira un tag de un dispositivo (mismos params
    que la asignación, en query). Fuente: guía del API y SDK de referencia
    (POST/DELETE sobre /tags/entities); la primera ejecución en vivo confirma
    el shape exacto — un error del manager se surfacea, no se finge."""
    query = f"/tags/entities?did={quote(did, safe='')}&tag={quote(tag, safe='')}"
    headers = darktrace_headers(cfg, query)
    status, resp_body = _send("DELETE", _url(cfg, query), headers=headers)
    return _text(status, resp_body)


# ---------------------------------------------------------------------------
# Despacho por registro externo (capa del ActionAdapter)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DarktraceActionResult:
    """Resultado de una escritura Darktrace: solo lo que reportó el API.
    outcome "accepted" = el API aceptó la petición (2xx); no se afirma más
    (el estado final lo registra Darktrace en su panel y en su historial de
    RESPOND). codeid = id de la acción creada (POST /antigena/manual) si el
    API lo dio; message = lo que el API dijo, tal cual."""

    action_type: str
    target: str
    outcome: str
    codeid: str
    message: str


def _darktrace_result(action_type: str, target: str, text: str) -> dict[str, Any]:
    """Resultado honesto de una escritura: parsea la respuesta del API (2xx ya
    garantizado por _text) y reporta codeid/message tal como vinieron."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise DarktraceBadResponseError(
            "la respuesta de Darktrace no es JSON válido"
        ) from exc
    root = doc if isinstance(doc, dict) else {}
    codeid = _node_text(root, "codeid")
    message = _node_text(root, "message")
    if not message:
        message = _node_text(root, "response")
    result = DarktraceActionResult(
        action_type=action_type,
        target=target,
        outcome="accepted",
        codeid=codeid,
        message=message,
    )
    return {
        "action_type": result.action_type,
        "target": result.target,
        "outcome": result.outcome,
        "codeid": result.codeid,
        "message": result.message,
    }


def darktrace_write(
    cfg: DarktraceConfig,
    action_type: str,
    target_id: str,
    params: dict[str, Any] | str | None,
) -> dict[str, Any]:
    """Escritura externa despachada por registro: mapea la acción a su llamada
    del API de Darktrace. Denegar por defecto: host/tokens ausentes, did
    vacío, params ilegibles, acción fuera del registro o duración
    ausente/ilegible → error tipado. La clave privada solo firma."""
    if not cfg.url or not cfg.public_token or not cfg.private_token:
        raise DarktraceWriteDeniedError(
            "Darktrace no configurado (MAMORI_DARKTRACE_URL/PUBLIC_TOKEN/PRIVATE_TOKEN)"
        )
    if not target_id:
        raise DarktraceWriteDeniedError(
            "falta el dispositivo objetivo (did de Darktrace) en target_id"
        )
    # params llega parseado (dict) desde la puerta; también se acepta el JSON
    # crudo (llamada directa): ilegible → BadResponse, nunca un vacío fingido.
    if params is None:
        root: dict[str, Any] = {}
    elif isinstance(params, str):
        try:
            parsed = json.loads(params)
        except json.JSONDecodeError as exc:
            raise DarktraceBadResponseError(
                "params de respuesta externa ilegibles"
            ) from exc
        root = parsed if isinstance(parsed, dict) else {}
    elif isinstance(params, dict):
        root = params
    else:
        raise DarktraceBadResponseError("params de respuesta externa ilegibles")

    if action_type == "darktrace_block_traffic":
        action = _node_text(root, "action") or "connection"
        if action not in ("connection", "quarantine"):
            raise DarktraceWriteDeniedError(
                f"acción de Antigena desconocida '{action}': el registro "
                "externo solo declara connection (bloquear tráfico) y "
                "quarantine (aislar el dispositivo)"
            )
        duration = _node_text(root, "duration")
        _require_positive_secs(duration, "duration")
        reason = _node_text(root, "reason")
        text = manual_antigena_action(
            cfg,
            ManualAntigenaRequest(
                did=target_id, action=action, duration=duration, reason=reason
            ),
        )
        return _darktrace_result("darktrace_block_traffic", target_id, text)
    if action_type == "darktrace_tag_device":
        tag = _node_text(root, "tag")
        if not tag:
            raise DarktraceWriteDeniedError(
                "falta el tag en params (nombre del tag de Darktrace)"
            )
        duration = _node_text(root, "duration")
        if duration:
            _require_positive_secs(duration, "duration")
        text = tag_device(cfg, tag, target_id, duration)
        return _darktrace_result("darktrace_tag_device", target_id, text)
    if action_type == "darktrace_untag_device":
        tag = _node_text(root, "tag")
        if not tag:
            raise DarktraceWriteDeniedError(
                "falta el tag en params (nombre del tag de Darktrace)"
            )
        text = untag_device(cfg, tag, target_id)
        return _darktrace_result("darktrace_untag_device", target_id, text)
    raise DarktraceWriteDeniedError(f"tipo de respuesta externa desconocido: {action_type}")


class DarktraceAdapter(ActionAdapter):
    """Capa de producción: respuestas externas (Darktrace). Los tipos del
    registro externo se despachan al API de Darktrace; todo lo demás es de la
    capa encerrante (WazuhManager — no se toca).

    Denegar por defecto: un tipo fuera del registro externo rehúsa la
    construcción (``ValueError`` — espejo del NoAdapter de Blood; adaptación
    Python: el ABC fija el tipo por adaptador, así que el enrutado por
    registro vive en ``build_darktrace_registry``, que monta un adaptador por
    tipo despachable encima del registro encerrante).

    En ``reverse``, la inversa sale del registro externo (simetría mutua);
    una acción sin inversa declarada (darktrace_block_traffic) se deniega
    tipada — el desbloqueo manual en el panel es la decisión documentada.
    """

    def __init__(self, cfg: DarktraceConfig, action_type: str):
        spec = get_external_spec(action_type)
        if spec is None:
            raise ValueError(f"tipo de acción fuera del registro externo: {action_type}")
        self.cfg = cfg
        self.action_type = action_type
        self._spec = spec

    @property
    def reversible(self) -> bool:
        return is_external_reversible(self.action_type)

    def execute(self, target: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return darktrace_write(self.cfg, self.action_type, target, params)

    def reverse(self, target: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self._spec.inverse_type:
            raise DarktraceWriteDeniedError(
                f"'{self.action_type}' no tiene inversa en el registro externo: "
                "las acciones manuales de Antigena expiran por duración; para "
                "retirarla antes, hágalo a mano en el panel de Darktrace"
            )
        return darktrace_write(self.cfg, self._spec.inverse_type, target, params)


#: Tipos despachables por la capa Darktrace (registro de respuesta externa).
_DARKTRACE_TYPES = (
    "darktrace_block_traffic",
    "darktrace_tag_device",
    "darktrace_untag_device",
)


def build_darktrace_registry(
    cfg: DarktraceConfig, inner: dict[str, ActionAdapter]
) -> dict[str, ActionAdapter]:
    """Enrutado por registro (espejo del stacking de Blood): los tipos del
    registro externo se despachan al API de Darktrace; el resto se delega a la
    capa encerrante (WazuhManager — no se toca). Adaptación Python: el ABC
    fija el tipo por adaptador, así que el envolvente se monta por tipo
    encima del registro interior."""
    registry = dict(inner)
    for action_type in _DARKTRACE_TYPES:
        registry[action_type] = DarktraceAdapter(cfg, action_type)
    return registry


# ---------------------------------------------------------------------------
# Fuente de detecciones (capa de producción del DetectionSource)
# ---------------------------------------------------------------------------


class DarktraceDetectionSource:
    """Capa de producción del DetectionSource (espejo de la capa
    ``DetectionSource.Darktrace`` de Blood): sondea GET /modelbreaches en la
    ventana configurada (lookback_seconds) y normaliza las detecciones.

    Denegar por defecto: sin configuración completa → Unreachable; respuesta
    ilegible → BadResponse — nunca un listado vacío que parezca «sin
    detecciones»."""

    def __init__(self, cfg: DarktraceConfig):
        self.cfg = cfg

    def detections(self) -> list[ExternalDetection]:
        cfg = self.cfg
        if not cfg.url or not cfg.public_token or not cfg.private_token:
            raise DetectionUnreachableError(
                "Darktrace no configurado "
                "(MAMORI_DARKTRACE_URL/PUBLIC_TOKEN/PRIVATE_TOKEN)"
            )
        ns = _now_ns()
        now_secs = ns // 1_000_000_000 if ns > 0 else 0
        starttime = (
            now_secs - cfg.lookback_seconds if now_secs > cfg.lookback_seconds else 0
        )
        # minscore=0: se traen todas las detecciones de la ventana (el modelo
        # interpreta la severidad; el adaptador no filtra ni valora).
        try:
            text = get_model_breaches(cfg, starttime, "0")
        except DarktraceHttpError as exc:
            raise DetectionUnreachableError(
                f"el manager Darktrace respondió con error {exc.status}: {exc.detail}"
            ) from exc
        except DarktraceBadResponseError as exc:
            raise DetectionBadResponseError(exc.detail) from exc
        except DarktraceUnreachableError as exc:
            raise DetectionUnreachableError(exc.detail) from exc
        except DarktraceWriteDeniedError as exc:
            raise DetectionUnreachableError(
                f"lectura de detecciones denegada: {exc.detail}"
            ) from exc
        except (DarktraceRequestError, DarktraceResponseError):
            raise DetectionUnreachableError("error de red contra Darktrace")
        return normalize_model_breaches(text)
