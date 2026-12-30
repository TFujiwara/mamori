# Reglas Sigma

Borradores (``status: test``) producidos por el agente de detecciones
(nivel 1) y revisados por una persona. Mamori nunca las despliega en un
SIEM: la conversión al motor de la organización es un paso manual.

## Formato

Cada regla es un fichero `<nombre>.yml` con la especificación Sigma más los
campos que exige `CONTRIBUTING.md`: `author`, `date` y `description`.
`SigmaAdapter.validate()` comprueba estos campos antes de aceptar un
borrador.

```yaml
title: <qué detecta, breve>
id: <uuid>
status: test          # solo pasa a "stable" tras revisión humana
description: <qué es y por qué importa>
author: <quién>
date: <YYYY-MM-DD>
references:
  - <enlace MITRE ATT&CK u otro>
logsource:
  category: <process_creation, authentication, ...>
  product: <windows, linux, ...>
  service: <sysmon, security, ...>
detection:
  selection:
    <campo>|<modificador>: <valor>
  condition: selection
falsepositives:
  - <falsos positivos conocidos>
level: <low|medium|high|critical>
tags:
  - attack.<tactic>
  - attack.t<technique>
```
