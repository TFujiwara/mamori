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

## Pendiente (decisión del autor)

- [ ] **Nombre y disponibilidad:** comprobar "mamori" en GitHub, PyPI y
      dominio antes de publicar.
- [ ] **Escaneo de secretos del historial:** el proyecto aún no es un
      repositorio git; al inicializarlo, escanear el historial en busca de
      secretos antes del primer push público.
- [ ] **Rellenar placeholders de SECURITY.md:** el email de contacto
      (`security@mamori.dev`) y el `USERNAME` de GitHub son marcadores.
- [ ] **Licencia:** el proyecto declara Apache-2.0 (LICENSE); el documento de
      diseño la deja como decisión pendiente del autor frente a AGPL-3.0.
- [ ] **Etiqueta de versión:** publicar `v1.0.0` (pyproject y
      `mamori.__version__ ya en 1.0.0`) con las advertencias del README.
