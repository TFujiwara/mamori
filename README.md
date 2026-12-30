# Mamori (守り)

Framework defensivo multiagente con separación estricta entre lectura y acción.

## Principios

- La telemetría es un dato hostil
- Solo lectura por defecto
- Toda acción exige aprobación humana
- Agnóstico del modelo (OpenAI, Ollama, LM Studio)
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
(HMAC-SHA256). El adaptador de referencia es dry-run: EDR/firewall/identidad
reales son integración de la organización.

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

## Interfaz web (v1.0)

Mamori sirve una interfaz local (SPA estática) y una API JSON viva sobre el
mismo núcleo que la CLI, con bind a `127.0.0.1` (la interfaz nunca se expone
a la red sin una decisión explícita del operador):

```bash
blood run mamori.web.main
```

La web vive en el runtime de Blood (el paquete Python es la referencia
congelada del núcleo y la CLI: no incluye servidor web).

Variables de entorno (opcionales, con defaults sensatos):

| Variable | Default | Qué hace |
|----------|---------|----------|
| `MAMORI_DB` | `mamori.db` | Ruta del grafo JSONL (el mismo archivo que la CLI) |
| `MAMORI_AUDIT_KEY` | (sin firma) | Clave del log firmado (la misma de la CLI) |
| `MAMORI_PORT` | `8765` | Puerto local |
| `MAMORI_UI` | `./src/mamori/web/ui` | Directorio de la interfaz |

La web **aprueba y deniega** decisiones de nivel 2: identidad humana
obligatoria (ni modelos ni modos automáticos), decisión registrada en el log
firmado con la acción exacta y su hash. La **ejecución** queda en la CLI
(`mamori contain`): alcance explícito y límite de ritmo. La interfaz no
muestra comandos ni salidas de terminal; los comandos viven en la CLI y en
[`docs/cli.md`](docs/cli.md).

## Roadmap

| Versión | Estado | Contenido |
|---------|--------|----------|
| v0.1 | ✅ | Triaje de alertas Wazuh, informe con evidencias |
| v0.2 | ✅ | Hunting: adaptadores Velociraptor (gRPC+mTLS) y OpenSearch |
| v0.3 | ✅ | Detecciones: motor Sigma + agente de detecciones |
| v0.4 | ✅ | Respuesta con aprobación humana: registro explícito, log firmado |
| v0.5 | ✅ | Modo purple: emulación en laboratorio aislado + matriz de cobertura |
| v1.0 | ✅ | Versión estable: plugins firmados (HMAC-SHA256), guía de adaptadores, interfaz web local con API viva |

## Plugins firmados (v1.0)

Los adaptadores de terceros se distribuyen como plugins firmados: manifiesto
con el SHA-256 del código + firma HMAC-SHA256 sellada con la clave del
operador (`mamori sign-plugin`). El registro carga un plugin sólo tras
verificar firma y hash: denegar por defecto en cada paso y el código de un
plugin rechazado no se importa nunca. Ver `docs/writing-an-adapter.md`.

## Advertencia

Núcleo del framework estable (v1.0). Las acciones de nivel 2+ están
**desactivadas por defecto** y los adaptadores de acción reales (EDR,
firewall, identidad) son integración de la organización: la referencia es
dry-run. El modo purple solo funciona en laboratorio demostrado aislado. No
se debe conectar a producción sin revisión completa.

## Licencia

AGPL-3.0-or-later — ver LICENSE. Obliga a publicar las modificaciones aunque
el software se ofrezca como servicio (SaaS): las mejoras vuelven a la
comunidad.