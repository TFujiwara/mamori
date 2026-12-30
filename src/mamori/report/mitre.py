"""MITRE ATT&CK mapping para el agente lector."""

from __future__ import annotations

from dataclasses import dataclass

# Mapeo simplificado para v0.1: keywords → técnica ATT&CK
TECHNIQUE_MAP: dict[str, dict[str, str]] = {
    "credential dumping": {
        "technique_id": "T1003",
        "name": "OS Credential Dumping",
    },
    "lsass": {
        "technique_id": "T1003",
        "name": "OS Credential Dumping",
    },
    "mimikatz": {
        "technique_id": "T1003.002",
        "name": "LSASS Memory",
    },
    "psexec": {
        "technique_id": "T1570",
        "name": "Lateral Tool Transfer",
    },
    "lateral movement": {
        "technique_id": "T1021",
        "name": "Remote Services",
    },
    "powershell encodedcommand": {
        "technique_id": "T1027",
        "name": "Obfuscated Files or Information",
    },
    "scheduled task": {
        "technique_id": "T1053",
        "name": "Scheduled Task/Job",
    },
    "registry run keys": {
        "technique_id": "T1547",
        "name": "Boot or Logon Autostart Execution",
    },
    "service creation": {
        "technique_id": "T1543.003",
        "name": "Windows Service",
    },
    "process injection": {
        "technique_id": "T1055",
        "name": "Process Injection",
    },
    "smb connect": {
        "technique_id": "T1021.002",
        "name": "SMB/Windows Admin Shares",
    },
    "remote desktop": {
        "technique_id": "T1021.001",
        "name": "Remote Desktop Protocol",
    },
    "pass the hash": {
        "technique_id": "T1550.002",
        "name": "Pass the Hash",
    },
    "pass the ticket": {
        "technique_id": "T1550.003",
        "name": "Pass the Ticket",
    },
    "brute force": {
        "technique_id": "T1110",
        "name": "Brute Force",
    },
    "phishing": {
        "technique_id": "T1566",
        "name": "Phishing",
    },
    "url": {
        "technique_id": "T1583",
        "name": "Acquire Infrastructure",
    },
    "download": {
        "technique_id": "T1105",
        "name": "Ingress Tool Transfer",
    },
    "base64": {
        "technique_id": "T1027",
        "name": "Obfuscated Files or Information",
    },
    "encode": {
        "technique_id": "T1027",
        "name": "Obfuscated Files or Information",
    },
}


def map_mitre(text: str) -> list[dict[str, str]]:
    """Dado un texto, devuelve la lista de técnicas MITRE detectadas."""
    detected = []
    text_lower = text.lower()

    for keyword, technique in TECHNIQUE_MAP.items():
        if keyword in text_lower and keyword not in [d["keyword"] for d in detected]:
            detected.append({**technique, "keyword": keyword, "confidence": "medium"})

    return detected


@dataclass(frozen=True)
class MitreEntry:
    """Entrada del mapa de keywords: keyword → técnica ATT&CK."""

    keyword: str
    technique_id: str
    name: str


def technique_map() -> list[MitreEntry]:
    """Tabla de mapeo como entradas tipadas (orden = ``TECHNIQUE_MAP``).

    Fuente única de verdad: la tabla se deriva de ``TECHNIQUE_MAP`` para
    que el mapa v0.1 y el corpus verificado (``mitre_data``) no diverjan.
    """
    return [
        MitreEntry(keyword=k, technique_id=v["technique_id"], name=v["name"])
        for k, v in TECHNIQUE_MAP.items()
    ]