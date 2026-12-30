"""Comprobación de aislamiento del laboratorio (salvaguarda de arranque).

Diseño (modo purple): "el modo purple se niega a arrancar si el laboratorio no
demuestra aislamiento (comprobación de red al inicio)". Denegar por defecto:
sin sondas configuradas no se puede demostrar aislamiento y el modo se niega.

Las sondas son direcciones de producción que el laboratorio NO debe poder
alcanzar. Si alguna responde, el laboratorio tiene salida y el modo se niega.
"""

from __future__ import annotations

import socket
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class LabProbe:
    """Una dirección de producción que el laboratorio no debe poder alcanzar."""

    name: str
    address: str  # "host:puerto"


@dataclass
class IsolationReport:
    """Resultado de la comprobación de red al inicio."""

    isolated: bool
    reasons: list[str]
    probes_checked: int = 0


def default_probe(address: str, timeout: float = 2.0) -> bool:
    """True si `address` (host:puerto) es alcanzable por TCP.

    Los errores de conexión cuentan como no alcanzable. Las pruebas inyectan
    su propia `probe_fn`; esta implementación es la real para arranques.
    """
    host, _, port = address.rpartition(":")
    if not host or not port.isdigit():
        return False
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def check_lab_isolation(
    probes: list[LabProbe],
    probe_fn: Callable[[str], bool] | None = None,
) -> IsolationReport:
    """Comprueba que el laboratorio no puede alcanzar la producción.

    Denegar por defecto: sin sondas, o con sondas mal formadas, el aislamiento
    no queda demostrado y `isolated` es False.
    """
    probe = probe_fn or default_probe
    reasons: list[str] = []
    checked = 0

    if not probes:
        reasons.append(
            "sin sondas de producción configuradas: el aislamiento no se puede "
            "demostrar (denegar por defecto)"
        )

    for p in probes:
        host, _, port = p.address.rpartition(":")
        if not host or not port.isdigit():
            reasons.append(f"sonda {p.name}: dirección mal formada {p.address!r}")
            continue
        checked += 1
        if probe(p.address):
            reasons.append(
                f"sonda {p.name} ({p.address}) alcanzable: el laboratorio tiene salida"
            )

    return IsolationReport(isolated=not reasons, reasons=reasons, probes_checked=checked)
