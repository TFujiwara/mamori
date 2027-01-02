![Mamori (守り)](mamori_principal_transparent.png)
---
Framework defensivo multiagente con separación estricta entre lectura y acción.

Este repo es la **versión Python** de Mamori: referencia v1.0.0 (núcleo,
agentes y CLI ejecutable `mamori`) y espejo vivo de la línea Blood: recibe
los mismos cambios que la versión Blood — Mamori Keppan (血判), puerto
tipado con la web viva — que vive en su propio repo (`mamori-keppan`).

## Principios

- La telemetría es un dato hostil
- Solo lectura por defecto
- Toda acción exige aprobación humana
- Agnóstico del modelo (Ollama, OpenAI-compatible, Anthropic)
- Todo verificable: cada afirmación enlaza a evidencia

## Arquitectura

Tres tipos de agente y solo uno llega a adaptadores de acción, siempre tras aprobación humana:

- **Analista**: fija objetivo y alcance
- **Orquestador/Planificador**: descompone en tareas
- **Grafo del caso**: memoria compartida con procedencia
- **Agente lector** (nivel 0): triaje y hunting, sin acciones
- **Agente de detecciones** (nivel 1): borradores de reglas
- **Agente de respuesta** (nivel 2): aislamiento, bloqueo, reverción con aprobación

## Instalación

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Uso básico (v0.1 — triaje de Wazuh)

```bash
mamori triage \
  --adapter wazuh \
  --alert-id 123456 \
  --model ollama \
  --ollama-model mistral
```

Produce un informe Markdown con cada afirmación enlazada a evidencia del grafo.

## Respuesta con aprobación (v0.4)

```bash
MAMORI_AUDIT_KEY=<clave> mamori respond --alert-id 123456 --scope 10.0.5.20
```

El agente de respuesta **propone** una acción del registro explícito (solo
acciones reversibles); una persona la aprueba o deniega en terminal
interactiva; la ejecución exige nivel 2 activado explícitamente con
`--enable-response`. Cada decisión queda en el log de auditoría firmado
(HMAC-SHA256). El camino de ejecución de la CLI (`mamori contain` y
`mamori respond --enable-response`) cablea la capa de producción desde el
entorno: `WazuhManagerAdapter` (contención vía active-response de Wazuh +
alta/baja de sondas + despliegue de honeypots, `MAMORI_WAZUH_*`/`MAMORI_AR_*`)
y `DarktraceAdapter` (respuestas NDR/EDR/XDR: Antigena y tags,
`MAMORI_DARKTRACE_*`). Sin configuración, las escrituras rehúsan tipadas —
nunca se simula un éxito (denegar por defecto); yara exige un backend aparte
y el comando AR de honeypots lo define el manager (variantes Windows y
Linux). EDR/firewall/identidad adicionales son integración de la
organización.

## Línea de comandos (v1.0)

Mamori es una herramienta **supervisada**: propone y una persona decide cada
acción de nivel 2. El nivel 3 existe, pero viene apagado. Documentación
completa en [`docs/cli.md`](docs/cli.md).

| Comando | Producto (perfil, nivel) | Qué hace |
|---------|--------------------------|----------|
| `mamori watch` | Watch (lector, 0) | Lee telemetría cruda y agrupa alertas en casos |
| `mamori hunt` | Hunt (lector, 0) | Investiga con consultas de solo lectura y acotadas |
| `mamori harden` | Harden (ingeniero, 1) | Redacta borradores Sigma desde hechos validados (`status: test`) |
| `mamori contain` | Contain (responsable, 2) | Ejecuta una acción ya aprobada, con su identificador |
| `mamori audit verify` | — | Verifica la cadena firmada (antiguas y nuevas verifican igual) |
| `mamori triage` | — (v0.1) | Triaje de alertas Wazuh con informe y evidencias |
| `mamori respond` | — (v0.4) | Propuesta de respuesta con aprobación humana |
| `mamori sign-plugin` | — (v1.0) | Firma manifiestos de plugins |
| `mamori prevent` | Prevention (prevención, propuestas) | Analiza el scope vivo, propone contramedidas al gate y diseña honeypots/sondas (nunca despliega) |
| `mamori detect` | — (responder) | Interpreta detecciones externas (Darktrace) y propone respuesta al gate |
| `mamori register-probe` | — (prevención) | Propone el alta de una sonda Wazuh (otra puerta) |
| `mamori deploy-honeypot` | — (prevención) | Propone el despliegue de un honeypot/decoy vía active-response (otra puerta) |
| `mamori chat` | — | REPL con un producto, las detecciones externas o el orquestador |

## Qué ha cambiado (espejo de la línea Blood)

Esta versión recibió los cambios de la línea Blood (`mamori-keppan`) en
tanta medida que la paridad es **completa** fuera de la web y los docs
(del entrypoint binario se espejó su cableado de producción; el
mecanismo `blood run` no aplica). Lo que llegó:

- **Wazuh**: puerto tipado del adaptador, lectura de assets afectados
  (agentes del manager), alta/baja real de sondas (POST/DELETE /agents — la
  clave devuelta nunca se registra) y capa unificada de contención vía
  active-response (`WazuhManagerAdapter`: isolate/block/disable con
  resultado honesto «dispatched» — solo lo que reportó el manager).
- **OpenSearch**: puerto tipado del adaptador (`index_alert`).
- **Telemetría**: identidad de endpoint y ciclo de software desde el
  indexer.
- **Notificación**: recepción de alertas — `index_alert` (nivel 2) +
  Notifier (log/webhook/email); `contain` notifica la ejecución y registra
  la alerta en el SIEM (fallo de entrega = advertencia tipada, el código de
  salida no cambia).
- **Chat**: núcleo conversacional compartido con human-in-the-loop, REPL
  (`mamori chat`), objetivo `detect` y contexto del operador marcado como
  dato hostil.
- **Prevención**: análisis de scope vivo, contramedidas al gate y
  **diseños** de honeypots/decoys y planes de sonda — artefactos de
  decisión humana (`mamori prevent`); alta de sondas (`mamori
  register-probe`, registro de inventario) y **despliegue de honeypots**
  (`mamori deploy-honeypot`, cuarto registro explícito — `HoneypotSpec`:
  desplegar↔retirar con simetría mutua). El agente de prevención solo
  diseña: el despliegue pasa por la puerta (aprobación humana + comando AR
  del manager con variantes Windows y Linux; sin configuración, denegar
  tipado — nunca se simula un éxito).
- **Detecciones externas**: módulo vendor-agnóstico (`mamori.detections`),
  adaptador Darktrace (firma HMAC-SHA1, GET /modelbreaches normalizado sin
  inventar identidad, Antigena manual y tags), tercer registro explícito
  (`ExternalSpec`: tag↔untag reversibles de verdad; `block_traffic` sin
  inversa a declaración — el desbloqueo es manual en el panel) y comando
  `mamori detect` (procedencia primero, propuesta al gate después).
- **Capas Live**: Velociraptor (el CLI oficial como subprocess — el mutual
  TLS y el parseo vienen con él; exige `MAMORI_VRL_CONFIG`) y motor YARA
  vivo (`MAMORI_YARA_BIN`).
- **Contrato de params**: `params_hint` en el registro de acciones — las
  acciones sobre agente (block/disable) exigen `agent` en params; el
  prompt del proponente y la coerción del adaptador son el mismo dato.
- **Cableado de ejecución**: `contain` y `respond --enable-response`
  cablean la capa de producción del entorno (`WazuhManagerAdapter` +
  `DarktraceAdapter` apilado); sin configuración, las escrituras rehúsan
  tipadas — nunca se simula un éxito — y yara deniega (requiere un
  backend aparte). Etiquetas honestas: «⚡ Ejecutada: {result}», el
  payload dice la verdad (`dispatched`/`accepted`).

Excluidos (específicos de la línea Blood): la web (`serve`, `/api/*`,
panel) y los docs de la línea. Del entrypoint binario
(`blood run mamori.cli.main`) solo se excluyó el mecanismo — su
cableado de producción (stack del CLI) sí se espejó en el camino de
ejecución.

## Interfaz web

La interfaz web con API viva no forma parte de esta versión: vive en la
versión Blood (`blood run mamori.web.main`, repo `mamori-keppan`). Esta
versión Python es la referencia del núcleo, los agentes y la CLI (espejo
vivo de la línea Blood); la ejecución aprobada queda en `mamori contain`
(alcance explícito y límite de ritmo), con identidad humana obligatoria y
decisión registrada en el log firmado.

## Roadmap

| Versión | Estado | Contenido |
|---------|--------|----------|
| v0.1 | ✅ | Triaje de alertas Wazuh, informe con evidencias |
| v0.2 | ✅ | Hunting: adaptadores Velociraptor (gRPC+mTLS) y OpenSearch |
| v0.3 | ✅ | Detecciones: motor Sigma + agente de detecciones |
| v0.4 | ✅ | Respuesta con aprobación humana: registro explícito, log firmado |
| v0.5 | ✅ | Modo purple: emulación en laboratorio aislado + matriz de cobertura |
| v1.0 | ✅ | Versión estable: plugins firmados (HMAC-SHA256), guía de adaptadores, interfaz web local con API viva |
| Paridad con la línea Blood | ✅ | Espejo vivo completo: WazuhManager (contención + sondas), Darktrace + detecciones externas, prevención (diseños, sin despliegue), notify, chat `detect`/contexto, capas Live, cableado de producción en la ejecución — ver «Qué ha cambiado» |

## Plugins firmados (v1.0)

Los adaptadores de terceros se distribuyen como plugins firmados: manifiesto
con el SHA-256 del código + firma HMAC-SHA256 sellada con la clave del
operador (`mamori sign-plugin`). El registro carga un plugin sólo tras
verificar firma y hash: denegar por defecto en cada paso y el código de un
plugin rechazado no se importa nunca. Ver `docs/writing-an-adapter.md`.

## Advertencia

Núcleo del framework estable (v1.0). Las acciones de nivel 2+ están
**desactivadas por defecto**: las capas de producción existen y la CLI las
cablea desde el entorno (`WazuhManagerAdapter` para contención y sondas,
`DarktraceAdapter` para respuestas NDR/EDR/XDR), pero sin configuración
las escrituras rehúsan tipadas — nunca se simula un éxito (denegar por
defecto). EDR/firewall/identidad adicionales son integración de la
organización. El modo purple solo funciona en laboratorio demostrado
aislado. No se debe conectar a producción sin revisión completa.

## Licencia

AGPL-3.0-or-later — ver LICENSE. Obliga a publicar las modificaciones aunque
el software se ofrezca como servicio (SaaS): las mejoras vuelven a la
comunidad.
