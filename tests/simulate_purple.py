"""Simulación v0.5: el bucle purple completo en el laboratorio.

Escenario: cuatro técnicas ATT&CK (dos ya cubiertas por la detección base del
laboratorio, dos con hueco de visibilidad). El bucle demuestra aislamiento,
emula, detecta, redacta borradores Sigma (`status: test`), valida con control
de falsos positivos y emite la matriz de cobertura.

No toca sistemas reales: emulador sintético y sondas de producción simuladas
(nunca alcanzables). Los borradores nunca se despliegan.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from mamori.adapters.sigma import SigmaAdapter
from mamori.purple import (
    LabProbe,
    PurpleSession,
    RuleSetDetector,
    SyntheticEmulator,
    Technique,
    TemplateRuleDrafter,
)

# La detección vigente del laboratorio antes de la sesión: solo cubre psexec.
BASELINE_RULES = [
    {
        "title": "Psexec execution",
        "logsource": {"category": "process_creation"},
        "detection": {
            "selection": {"Image|endswith": "\\psexec.exe"},
            "condition": "selection",
        },
    }
]

TECHNIQUES = [
    Technique(
        "T1003.002",
        "LSASS Memory",
        detection_hints={
            "Image|endswith": "\\mimikatz.exe",
            "CommandLine|contains": "sekurlsa::logonpasswords",
        },
    ),
    Technique(
        "T1570",
        "Lateral Tool Transfer",
        detection_hints={"Image|endswith": "\\psexec.exe"},
    ),
    # T1055 sin telemetría dejada: hueco de visibilidad honesto.
    Technique("T1055", "Process Injection"),
    Technique(
        "T1110",
        "Brute Force",
        detection_hints={"Image|endswith": ".exe"},  # deliberadamente amplia
    ),
]

TRACES = {
    "T1003.002": [
        {
            "Image": "C:\\Users\\Public\\mimikatz.exe",
            "CommandLine": 'mimikatz.exe "sekurlsa::logonpasswords"',
        }
    ],
    "T1570": [{"Image": "C:\\Tools\\psexec.exe", "CommandLine": "psexec.exe \\\\lab-pc cmd"}],
    "T1110": [{"Image": "C:\\Tools\\crack.exe", "CommandLine": "crack.exe passwords.txt"}],
}

CLEAN_BASELINE = [
    {"Image": "C:\\Windows\\System32\\svchost.exe", "CommandLine": "svchost.exe -k netsvcs"}
]


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        rules_dir = Path(tmp) / "rules"
        rules_dir.mkdir()
        sigma = SigmaAdapter(rules_dir=rules_dir)

        session = PurpleSession(
            emulator=SyntheticEmulator(traces=TRACES),
            detector=RuleSetDetector(BASELINE_RULES),
            drafter=TemplateRuleDrafter(sigma),
            sigma=sigma,
            lab_probes=[LabProbe("siem-produccion", "10.0.9.9:443")],
            probe_fn=lambda addr: False,  # sonda simulada: laboratorio aislado
            clean_baseline=CLEAN_BASELINE,
        )

        print("🧪 Sesión purple — laboratorio aislado (sondas simuladas)\n")
        report = session.run(TECHNIQUES)

        print(report.markdown)
        print(
            f"Resumen: {report.emulated} técnicas emuladas · "
            f"{report.gaps_found} huecos · {report.rules_proposed} borradores "
            f"(status: test) · {report.validated} validadas sin falsos positivos."
        )
        # Salvaguarda: ningún borrador se autonomina en rules/.
        assert sigma.list_rules() == []
        print(f"Directorio de reglas intacto (revisión humana pendiente): {sigma.list_rules()}")
        print("✅ Bucle purple completo; las reglas propuestas requieren revisión humana.")


if __name__ == "__main__":
    main()
