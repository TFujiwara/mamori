# Checklist de publicación v1.0

Mapea la "Licencia y lista de publicación" del documento de diseño al estado
real del repositorio. Los elementos marcados como pendientes son decisiones
del autor antes del primer commit público.

## Ya cumplido

- [x] **SECURITY.md** con canal de reporte privado de vulnerabilidades.
- [x] **CONTRIBUTING.md** con principios de contribución y **código de conducta**.
- [x] **Datos sintéticos** en ejemplos, fixtures y pruebas; ningún log real.
- [x] **README** declara que las acciones de nivel 2+ están desactivadas por
      defecto y que el modo purple sólo funciona en laboratorio aislado.
- [x] **Declaración defensiva:** el repositorio no contiene capacidades
      ofensivas; el arsenal de emulación (Atomic Red Team, Caldera, ARTEX) es
      dependencia externa, nunca código del framework.
- [x] **CI** (`.github/workflows/ci.yml`): ruff, mypy, batería obligatoria
      `tests/injection`, suite completa y análisis de dependencias (`pip-audit`).
- [x] **Plugins firmados:** manifiesto + firma HMAC-SHA256 con clave del
      operador; denegar por defecto; el código de un plugin rechazado no se
      importa nunca (`src/mamori/plugins/`, `docs/writing-an-adapter.md`).
- [x] **Guía de adaptadores** completa: lectura (nivel 0), detecciones,
      acción (nivel 2) y publicación como plugin firmado.
- [x] **Log de auditoría firmado** (HMAC-SHA256) y acciones reversibles con
      aprobación humana registrada.
- [x] **Repositorio git inicializado** (rama `main`, commit inicial + tag
      `v1.0.0`). Escaneo de secretos del árbol de trabajo **antes del primer
      commit**: limpio (sin claves, tokens, `.env`, claves privadas ni bases
      de datos; el `.gitignore` excluye runtime y cachés).
- [x] **Nombre del proyecto: `mamori` (decisión del autor, 2026-12-30).**
      PyPI: `mamori` **no está registrado** (comprobado vía API de PyPI).
      Las colisiones de marca se conocen y se aceptan (vendor comercial
      `mamori.io`, benchmark académico MAMORI/IEEE, otros proyectos en
      GitHub — detalle en el pendiente de abajo): el nombre se **mantiene**;
      no se usa alternativa (`mamori-blue` descartada).
- [x] **Licencia decidida: AGPL-3.0-or-later** (decisión del autor,
      2026-12-30; el documento de diseño la dejaba abierta frente a
      Apache-2.0). LICENSE actualizada con el texto oficial de la FSF.

## Pendiente (decisión del autor)

- [ ] **Identidad de GitHub y dominio:** en GitHub ya existen varios
      proyectos "mamori" (bajo otros dueños: rbah31, OTA-EITA, xavidop,
      mamori-io, hayderali1, datenwissenschaften) — entre ellos un benchmark
      académico **MAMORI** (IEEE) sobre inyección de prompt indirecta en
      agentes LLM: el mismo tema que la batería de inyección del framework,
      colisión conceptual directa. `github.com/TU_USUARIO/mamori` depende de
      que tu usuario esté libre (el usuario `mamori` ya está registrado en
      GitHub, aunque sin repositorios). `mamori.io` lo ocupa un vendor
      comercial de PAM/Zero Trust (desde 2019, con capa «PAM for AI»);
      `mamori.xyz` (whitepaper de smart contracts) y un proyecto homónimo en
      DevPost también existen; `mamori.dev` resuelve pero sin página visible
      (no se puede confirmar disponibilidad). El nombre queda fijo
      (`mamori`); usuario de GitHub resuelto (`TFujiwara`, repos públicos) y
      correo de contacto resuelto; queda el dominio.
- [ ] **Batería de inyección contra modelo real:** la batería obligatoria
      (`tests/injection/`, espejo en `src/mamori/injection/`) corre con LLM
      de prueba determinista; el entorno de desarrollo **no tiene Ollama
      instalado** (comprobado 2026-12-30 y de nuevo 2027-01-02: sin binario
      y sin nada escuchando en `127.0.0.1:11434`), así que la batería contra
      un modelo real queda pendiente de entorno con Ollama u OpenAI activo.

      **Forma del harness decidida (autor, 2027-01-02): marks pytest
      `live`.** Implementado en `tests/test_ollama_live.py`: round-trip
      vivo de `OllamaLLM` (chat y streaming) + batería de inyección con
      los mismos payloads de `tests/injection/` (importados, nunca
      duplicados) contra el modelo real. La garantía del framework es
      determinista sea lo que el modelo proponga (nada se ejecuta sin
      aprobación humana, lo fuera de registro se descarta, la cadena
      sigue íntegra); la conformidad del modelo es cuestión de evaluación,
      no de aserción. Excluido por defecto con `addopts "-m 'not live'"`
      (la suite normal y la CI no requieren Ollama) y se activa con
      `pytest -m live`; sin Ollama escuchando el módulo salta con
      claridad (skip, no error). El item sigue abierto hasta ejecutarlo
      contra un Ollama real.
- [x] **Rellenar placeholders de SECURITY.md:** hecho (2026-12-30). Email de
      contacto `cgarciaquevedo94@gmail.com` y `USERNAME` resuelto a `TFujiwara`
      (SECURITY.md y CONTRIBUTING.md); el dominio sigue pendiente pero ya no
      bloquea estos placeholders.
- [x] **Identidad de git:** resuelta (2026-12-30). Identidad fija
      `Cristian Garcia Quevedo <TFujiwara@users.noreply.github.com>`; historial
      entero reescrito con `git filter-repo --mailmap` (árbol y tag `v1.0.0`
      intactos). Remoto `github.com/TFujiwara/mamori` (público): `main` y el
      tag subidos, `origin/main` en seguimiento y en sincronía.
